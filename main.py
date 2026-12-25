import sys

from app.auth_manager import AuthManager
from app.db import Database
from app.detection import Detector
from app.limits import ConnectionLimiter
from app.recorder import EventRecorder
from app.session import SSH_PROFILE, TELNET_PROFILE, SessionService
from app.ssh.ssh_server import HoneySSHServer
from app.stats import StatsManager
from app.utils import now_iso, log, SupportedProtocols, Event, EventType, Classification
import asyncio
from contextlib import suppress
from app.startup import start_ssh_honeypot, start_telnet_honeypot
import signal
from prometheus_client import start_http_server

shutdown_event = asyncio.Event()


async def test_db():
    database = Database()
    try:
        print("Initializing database and logging a test event...")
        await database.open()
        ts = now_iso()
        await EventRecorder(database).log_event(Event(
            timestamp=ts, src_ip="127.0.0.1", src_port=55555, dst_port=2222,
            protocol=SupportedProtocols.SSH, event_type=EventType.AUTH_ATTEMPT,
            raw="root:password123", parsed='{"user":"root"}',
            classification=Classification.PASSWORD_GUESS, confidence=0.9,
            details='{"failed_attempts": 12}', headers="{}"))

        rows = await database.query_recent_logs(20)
        print("\nRecent logs:")
        for r in rows:
            print(r["id"], r["timestamp"], r["protocol"], r["event_type"], r["classification"])

    except Exception as e:
        print("An error occurred:", e)

    finally:
        print("\nDone. Closing DB...")
        await database.close()

async def main():
    try:
        start_http_server(8000)
        log.info("[MONITORING] Prometheus metrics server started on port 8000")
    except Exception as e:
        log.error(f"[MONITORING] Failed to start metrics server: {e}")

    database = Database()
    await database.open()
    stats = StatsManager(database)
    await stats.load_today_stats()
    recorder = EventRecorder(database, stats)
    stats_saver = asyncio.create_task(stats.run_background_saver(interval=30))

    # Created here so that shutdown can stop their cleanup tasks.
    # Grants and scan rows are per protocol. Detection and scan bursts look at both together.
    detector = Detector.from_config()
    arrivals: dict[str, list[float]] = {}
    ssh_auth_manager = AuthManager(arrivals)
    telnet_auth_manager = AuthManager(arrivals)
    ssh_service = SessionService(recorder, ssh_auth_manager, SSH_PROFILE, detector)
    telnet_service = SessionService(recorder, telnet_auth_manager, TELNET_PROFILE, detector)
    # One limiter for all SSH connections: asyncssh makes a HoneySSHServer for each of them.
    ssh_limiter = ConnectionLimiter.from_config("SSH")
    # The per-IP limits count both protocols together.
    telnet_limiter = ConnectionLimiter.from_config("TELNET", share_with=ssh_limiter)
    ssh_server = await start_ssh_honeypot(ssh_service, ssh_limiter, port=2222)
    telnet_server = await start_telnet_honeypot(telnet_service, telnet_limiter, port=2223)
    log.info("Honeypot running. SSH on 2222, Telnet on 2223. Ctrl+C to stop.")

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
            loop.add_signal_handler(sig, lambda: stop_event.set())
        except NotImplementedError:
            pass

    try:
        await stop_event.wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        log.info("[SHUTDOWN] Stopping servers...")

        try:
            # Stop listening first, so that nothing new arrives while the sessions close.
            ssh_server.close()
            await HoneySSHServer.close_all_sessions()
            await asyncio.wait_for(ssh_server.wait_closed(), timeout=3.0)
        except Exception as e:
            log.error(f"SSH stop error: {e}")

        try:
            await telnet_server.stop()
        except Exception as e:
            log.error(f"Telnet stop error: {e}")

        for service in (ssh_service, telnet_service):
            try:
                await service.close()
            except Exception as e:
                log.error(f"Final scan write error: {e}")

        await ssh_auth_manager.close_cleaning_task()
        await telnet_auth_manager.close_cleaning_task()

        # It would otherwise still be running when the database is closed.
        stats_saver.cancel()
        with suppress(asyncio.CancelledError):
            await stats_saver

        log.info("[SHUTDOWN] Flushing final stats to database...")
        try:
            await stats.flush()
        except Exception as e:
            log.error(f"Final stats flush error: {e}")

        await database.close()
        print("[SHUTDOWN] Cleanup complete. Exit.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)

