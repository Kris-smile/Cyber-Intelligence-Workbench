import logging
import time

from kombu.exceptions import OperationalError
from sqlalchemy.exc import SQLAlchemyError

from ciw.intel_jobs import queue_due_sources
from ciw.report_jobs import queue_due_report
from ciw.notification_jobs import expire_deliveries
from ciw.triage_schedule import queue_due_triage
from ciw.tasks import configure_broker, dispatch_one


def main():
    configure_broker()
    logging.basicConfig(level=logging.INFO)
    next_scan = next_triage = 0.0
    while True:
        try:
            if time.monotonic() >= next_scan:
                queue_due_sources()
                queue_due_report()
                expire_deliveries()
                next_scan = time.monotonic() + 15
            if time.monotonic() >= next_triage:
                queue_due_triage()
                next_triage = time.monotonic() + 300
            if not dispatch_one():
                time.sleep(1)
        except (OperationalError, SQLAlchemyError):
            logging.warning("Task dispatch dependency unavailable")
            time.sleep(3)


if __name__ == "__main__":
    main()
