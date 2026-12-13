# Scheduled work

Select an approved website and save daily, weekly or monthly frequency. UTC only. Due dates use elapsed days or next calendar month clamped to a valid day. Manual or archived sites have no next run. The same dispatcher checks up to five due schedules, then claims one job. Failed admission delays a scheduled attempt by one hour. No continuous uptime claims. Settings enables simple completion/failure notifications for owners with email. No alert thresholds, transport retries or proof of external delivery.

GET `/live/` shows application response. `/ready/` checks SQL and a dispatcher pulse within 90 seconds. Not proof the scanner can reach the network. A one-shot worker temporarily produces a pulse. No public metrics. Inspect queue counts privately via `python manage.py shell -c 'from agency.models import Job; from django.db.models import Count; print(list(Job.objects.values("state").annotate(total=Count("pk"))))'`.
