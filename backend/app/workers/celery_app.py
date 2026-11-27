from celery import Celery

from app.core.config import get_settings

_settings = get_settings()

# A whole scan (all tools) gets the soft limit: the task then marks the scan `failed`.
# The hard limit kills a worker child that ignores the soft one (e.g. truly hung).
SCAN_SOFT_TIME_LIMIT_S = _settings.scan_soft_time_limit_s
SCAN_HARD_TIME_LIMIT_S = SCAN_SOFT_TIME_LIMIT_S + 300

celery_app = Celery(
    "secplat",
    broker=_settings.redis_url,
    backend=_settings.redis_url,
    include=["app.workers.tasks"],
)
celery_app.conf.update(
    task_acks_late=True,  # a crashed worker's scan is redelivered; run_scan is idempotent
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,  # scans are long; don't hoard them
    # Redis redelivers unacked tasks after this, so it must exceed the hard limit,
    # or a still-running scan would be started a second time.
    broker_transport_options={"visibility_timeout": SCAN_HARD_TIME_LIMIT_S + 600},
)
