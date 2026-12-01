"""Single-instance local schedule job. Production should use a managed deduplicated queue."""
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from app import app, db, uid, now, notify

app  # Import initializes the API module; startup() creates the schema and local demo tenant.
app.router.on_startup[0]()
print('LocalDesk scheduler running. It creates tomorrow reviews at 16:00 business-local time.')
while True:
    try:
        with db() as conn:
            for business in conn.execute("SELECT id,owner_id,timezone FROM businesses WHERE status='active'").fetchall():
                local=datetime.now(ZoneInfo(business['timezone']))
                if local.hour != 16:
                    continue
                target=(local.date()+timedelta(days=1)).isoformat()
                deadline=datetime.combine(local.date(),datetime.strptime('17:00','%H:%M').time(),local.tzinfo).isoformat()
                review_id=uid()
                inserted=conn.execute("INSERT OR IGNORE INTO schedule_reviews(id,business_id,target_date,generated_at,deadline_at,status) VALUES(?,?,?,?,?,'pending')",(review_id,business['id'],target,now(),deadline))
                if inserted.rowcount:
                    notify(conn,business['owner_id'],'Schedule ready to review',f'Review appointments for {target} before 5:00 PM.','schedule.review')
    except Exception as exc:
        print(f'Schedule tick failed: {type(exc).__name__}: {exc}',flush=True)
    time.sleep(60)
