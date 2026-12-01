from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets, sqlite3, time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from typing import Literal
from fastapi import FastAPI, Header, HTTPException, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH=os.getenv('LOCALDESK_DB',str(Path(__file__).with_name('localdesk.db')))
SECRET=os.getenv('LOCALDESK_SECRET','local-development-only-change-before-deploy')
app=FastAPI(title='LocalDesk API',version='1.0.0',description='Tenant-scoped customer support and booking operations')
app.add_middleware(CORSMiddleware,allow_origins=os.getenv('CORS_ORIGINS','http://localhost:5173,http://127.0.0.1:5173').split(','),allow_credentials=True,allow_methods=['*'],allow_headers=['*'])
SCHEMA='''
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('customer','business')),created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS businesses(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES users(id),name TEXT NOT NULL,category TEXT NOT NULL,description TEXT DEFAULT '',address TEXT DEFAULT '',timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',status TEXT NOT NULL DEFAULT 'active',open_time TEXT NOT NULL DEFAULT '09:00',close_time TEXT NOT NULL DEFAULT '18:00',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(business_id TEXT NOT NULL REFERENCES businesses(id),user_id TEXT NOT NULL REFERENCES users(id),role TEXT NOT NULL CHECK(role IN ('owner','manager','staff')),active INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(business_id,user_id));
CREATE TABLE IF NOT EXISTS services(id TEXT PRIMARY KEY,business_id TEXT NOT NULL REFERENCES businesses(id),name TEXT NOT NULL,description TEXT DEFAULT '',duration INTEGER NOT NULL CHECK(duration BETWEEN 5 AND 720),price REAL,active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS conversations(id TEXT PRIMARY KEY,business_id TEXT NOT NULL REFERENCES businesses(id),customer_id TEXT NOT NULL REFERENCES users(id),status TEXT NOT NULL DEFAULT 'open',created_at TEXT NOT NULL,last_message_at TEXT NOT NULL,UNIQUE(business_id,customer_id));
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,conversation_id TEXT NOT NULL REFERENCES conversations(id),sender_id TEXT NOT NULL REFERENCES users(id),body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 4000),created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS appointments(id TEXT PRIMARY KEY,business_id TEXT NOT NULL REFERENCES businesses(id),customer_id TEXT NOT NULL REFERENCES users(id),service_id TEXT NOT NULL REFERENCES services(id),start_at TEXT NOT NULL,end_at TEXT NOT NULL,timezone TEXT NOT NULL,status TEXT NOT NULL,note TEXT DEFAULT '',service_name TEXT NOT NULL,duration INTEGER NOT NULL,price REAL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_appointments_business_start ON appointments(business_id,start_at);
CREATE TABLE IF NOT EXISTS appointment_history(id TEXT PRIMARY KEY,appointment_id TEXT NOT NULL REFERENCES appointments(id),old_status TEXT,new_status TEXT NOT NULL,actor_id TEXT NOT NULL REFERENCES users(id),reason TEXT DEFAULT '',created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS schedule_reviews(id TEXT PRIMARY KEY,business_id TEXT NOT NULL REFERENCES businesses(id),target_date TEXT NOT NULL,generated_at TEXT NOT NULL,deadline_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',reviewer_id TEXT,reviewed_at TEXT,UNIQUE(business_id,target_date));
CREATE TABLE IF NOT EXISTS notifications(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),title TEXT NOT NULL,body TEXT NOT NULL,kind TEXT NOT NULL,read_at TEXT,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL REFERENCES users(id),business_id TEXT,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS idempotency_keys(key TEXT NOT NULL,user_id TEXT NOT NULL REFERENCES users(id),scope TEXT NOT NULL,response TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(key,user_id,scope));
'''
@contextmanager
def db():
 c=sqlite3.connect(DB_PATH,timeout=20); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA busy_timeout=20000')
 try: yield c; c.commit()
 except Exception: c.rollback(); raise
 finally: c.close()
def now(): return datetime.now(timezone.utc).isoformat()
def day_utc_bounds(day, tz):
 start=datetime.combine(day,datetime.min.time(),tz).astimezone(timezone.utc).isoformat()
 end=datetime.combine(day+timedelta(days=1),datetime.min.time(),tz).astimezone(timezone.utc).isoformat()
 return start,end
def uid(): return secrets.token_urlsafe(16)
def phash(p,s=None):
 s=s or secrets.token_bytes(16); return base64.urlsafe_b64encode(s+hashlib.pbkdf2_hmac('sha256',p.encode(),s,310000)).decode()
def verify(p,v):
 try:
  b=base64.urlsafe_b64decode(v.encode()); return hmac.compare_digest(b[16:],hashlib.pbkdf2_hmac('sha256',p.encode(),b[:16],310000))
 except Exception: return False
def make_token(u):
 p=base64.urlsafe_b64encode(json.dumps({'sub':u['id'],'exp':int(time.time())+3600},separators=(',',':')).encode()).rstrip(b'='); sig=hmac.new(SECRET.encode(),p,hashlib.sha256).digest(); return p.decode()+'.'+base64.urlsafe_b64encode(sig).decode().rstrip('=')
def current_user(authorization:str|None=Header(default=None)):
 if not authorization or not authorization.startswith('Bearer '): raise HTTPException(401,'Sign in to continue')
 try:
  p,s=authorization[7:].split('.'); claims=json.loads(base64.urlsafe_b64decode(p+'='*(-len(p)%4))); sig=base64.urlsafe_b64decode(s+'='*(-len(s)%4))
  if not hmac.compare_digest(sig,hmac.new(SECRET.encode(),p.encode(),hashlib.sha256).digest()) or claims['exp']<time.time(): raise ValueError()
 except Exception: raise HTTPException(401,'Session expired; sign in again')
 with db() as c: u=c.execute('SELECT id,name,email,role FROM users WHERE id=?',(claims['sub'],)).fetchone()
 if not u: raise HTTPException(401,'Account is no longer available')
 return dict(u)
U=Depends(current_user)
def member(c,bid,u,roles=('owner','manager','staff')):
 m=c.execute('SELECT role FROM memberships WHERE business_id=? AND user_id=? AND active=1',(bid,u['id'])).fetchone()
 if not m or m['role'] not in roles: raise HTTPException(403,'You do not have access to this business')
 return m['role']
def notify(c,user,title,body,kind): c.execute('INSERT INTO notifications VALUES(?,?,?,?,?,?,?)',(uid(),user,title,body,kind,None,now()))
def audit(c,u,bid,action,typ,obj): c.execute('INSERT INTO audit_events VALUES(?,?,?,?,?,?,?)',(uid(),u['id'],bid,action,typ,obj,now()))
class Register(BaseModel):
 name:str=Field(min_length=2,max_length=100); email:str=Field(min_length=5,max_length=254); password:str=Field(min_length=12,max_length=128); account_type:Literal['customer','business']='customer'; business_name:str|None=None; category:str|None=None
class Login(BaseModel): email:str; password:str
class ServiceIn(BaseModel): name:str=Field(min_length=2,max_length=100); description:str=Field(default='',max_length=500); duration:int=Field(ge=5,le=720); price:float|None=Field(default=None,ge=0)
class MessageIn(BaseModel): body:str=Field(min_length=1,max_length=4000)
class BookingIn(BaseModel): business_id:str; service_id:str; start_at:datetime; note:str=Field(default='',max_length=1000)
class Decision(BaseModel): reason:str=Field(default='',max_length=500)
class ProfileIn(BaseModel): name:str|None=Field(default=None,min_length=2,max_length=120); description:str|None=Field(default=None,max_length=2000); address:str|None=Field(default=None,max_length=500); open_time:str|None=None; close_time:str|None=None
@app.on_event('startup')
def startup():
 if os.getenv('ENVIRONMENT','development')=='production' and (not os.getenv('LOCALDESK_SECRET') or len(os.getenv('LOCALDESK_SECRET',''))<32): raise RuntimeError('Production requires LOCALDESK_SECRET with at least 32 characters')
 Path(DB_PATH).parent.mkdir(parents=True,exist_ok=True)
 with db() as c:
  c.executescript(SCHEMA)
  seed_default='false' if os.getenv('ENVIRONMENT')=='production' else 'true'
  if os.getenv('LOCALDESK_DEMO_SEED',seed_default).lower()=='true' and not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
   stamp=now(); owner,customer,biz=uid(),uid(),uid()
   c.execute('INSERT INTO users VALUES(?,?,?,?,?,?)',(owner,'Aarav Mehta','owner@localdesk.demo',phash('LocalDeskDemo!2026'),'business',stamp)); c.execute('INSERT INTO users VALUES(?,?,?,?,?,?)',(customer,'Anaya Sharma','customer@localdesk.demo',phash('LocalDeskDemo!2026'),'customer',stamp))
   c.execute('INSERT INTO businesses(id,owner_id,name,category,description,address,created_at) VALUES(?,?,?,?,?,?,?)',(biz,owner,'Studio Mysa','Salon','A neighbourhood studio for thoughtful cuts, colour and care.','Indiranagar, Bengaluru',stamp)); c.execute('INSERT INTO memberships VALUES(?,?,?,1)',(biz,owner,'owner'))
   for n,d,m,p in [('Signature haircut','Consultation and precision haircut',45,850),('Hair spa','Restorative wash and treatment',60,1400),('Consultation','A complimentary 15 minute consultation',15,0)]: c.execute('INSERT INTO services VALUES(?,?,?,?,?,?,1,?)',(uid(),biz,n,d,m,p,stamp))
@app.get('/health')
def health(): return {'status':'ok','service':'localdesk-api','time':now()}
@app.post('/api/v1/auth/register')
def register(x:Register):
 email=x.email.strip().lower()
 if '@' not in email: raise HTTPException(422,'Enter a valid email address')
 with db() as c:
  if c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone(): raise HTTPException(409,'An account with this email already exists')
  if x.account_type=='business' and not (x.business_name and x.category): raise HTTPException(422,'Business name and category are required')
  ident=uid(); c.execute('INSERT INTO users VALUES(?,?,?,?,?,?)',(ident,x.name.strip(),email,phash(x.password),x.account_type,now())); business=None
  if x.account_type=='business':
   bid=uid(); c.execute('INSERT INTO businesses(id,owner_id,name,category,created_at) VALUES(?,?,?,?,?)',(bid,ident,x.business_name.strip(),x.category.strip(),now())); c.execute('INSERT INTO memberships VALUES(?,?,?,1)',(bid,ident,'owner')); business=dict(c.execute('SELECT * FROM businesses WHERE id=?',(bid,)).fetchone())
  return {'access_token':make_token({'id':ident}),'token_type':'bearer','user':{'id':ident,'name':x.name,'email':email,'role':x.account_type},'business':business}
@app.post('/api/v1/auth/login')
def login(x:Login):
 with db() as c: u=c.execute('SELECT * FROM users WHERE email=?',(x.email.strip().lower(),)).fetchone()
 if not u or not verify(x.password,u['password_hash']): raise HTTPException(401,'Email or password is incorrect')
 return {'access_token':make_token(u),'token_type':'bearer','user':{'id':u['id'],'name':u['name'],'email':u['email'],'role':u['role']}}
@app.get('/api/v1/auth/me')
def me(u=U): return u
@app.get('/api/v1/my/businesses')
def my_businesses(u=U):
 with db() as c: return [dict(r) for r in c.execute('SELECT b.*,m.role membership_role FROM businesses b JOIN memberships m ON m.business_id=b.id WHERE m.user_id=? AND m.active=1',(u['id'],)).fetchall()]
@app.get('/api/v1/businesses')
def businesses(q:str|None=None,category:str|None=None):
 with db() as c:
  sql="SELECT b.*,(SELECT COUNT(*) FROM services s WHERE s.business_id=b.id AND s.active=1) service_count FROM businesses b WHERE b.status='active'"; args=[]
  if q: sql+=' AND (b.name LIKE ? OR b.category LIKE ? OR b.description LIKE ?)'; args += [f'%{q}%']*3
  if category: sql+=' AND lower(b.category)=lower(?)'; args.append(category)
  return [dict(r) for r in c.execute(sql+' ORDER BY b.name',args).fetchall()]
@app.get('/api/v1/businesses/{bid}')
def business(bid:str):
 with db() as c:
  b=c.execute("SELECT * FROM businesses WHERE id=? AND status='active'",(bid,)).fetchone()
  if not b: raise HTTPException(404,'Business not found')
  return {**dict(b),'services':[dict(s) for s in c.execute('SELECT id,name,description,duration,price FROM services WHERE business_id=? AND active=1',(bid,)).fetchall()]}
@app.get('/api/v1/businesses/{bid}/services')
def services(bid:str):
 with db() as c: return [dict(r) for r in c.execute('SELECT id,name,description,duration,price FROM services WHERE business_id=? AND active=1 ORDER BY name',(bid,)).fetchall()]
@app.get('/api/v1/businesses/{bid}/dashboard')
def dashboard(bid:str,u=U):
 with db() as c:
  member(c,bid,u); b=c.execute('SELECT timezone FROM businesses WHERE id=?',(bid,)).fetchone(); today=datetime.now(ZoneInfo(b['timezone'])).date().isoformat()
  rows=c.execute('SELECT status,COUNT(*) n FROM appointments WHERE business_id=? AND date(start_at)=? GROUP BY status',(bid,today)).fetchall(); pending=c.execute("SELECT COUNT(*) FROM appointments WHERE business_id=? AND status IN ('requested','pending_approval')",(bid,)).fetchone()[0]
  chats=c.execute("SELECT COUNT(*) FROM conversations WHERE business_id=? AND status='open'",(bid,)).fetchone()[0]
  return {'business_id':bid,'today':today,'by_status':{r['status']:r['n'] for r in rows},'pending_approvals':pending,'open_conversations':chats}
@app.patch('/api/v1/businesses/{bid}')
def update_business(bid:str,x:ProfileIn,u=U):
 with db() as c:
  member(c,bid,u,('owner','manager')); fields=x.model_dump(exclude_none=True)
  if 'open_time' in fields and 'close_time' in fields and fields['open_time']>=fields['close_time']: raise HTTPException(422,'Closing time must be later than opening time')
  if fields: c.execute('UPDATE businesses SET '+','.join(k+'=?' for k in fields)+' WHERE id=?',[*fields.values(),bid]); audit(c,u,bid,'business.updated','business',bid)
  r=c.execute('SELECT * FROM businesses WHERE id=?',(bid,)).fetchone()
  if not r: raise HTTPException(404,'Business not found')
  return dict(r)
@app.post('/api/v1/businesses/{bid}/services')
def add_service(bid:str,x:ServiceIn,u=U):
 with db() as c:
  member(c,bid,u,('owner','manager')); sid=uid(); c.execute('INSERT INTO services VALUES(?,?,?,?,?,?,1,?)',(sid,bid,x.name,x.description,x.duration,x.price,now())); audit(c,u,bid,'service.created','service',sid); return dict(c.execute('SELECT * FROM services WHERE id=?',(sid,)).fetchone())
@app.delete('/api/v1/services/{sid}')
def archive_service(sid:str,u=U):
 with db() as c:
  s=c.execute('SELECT * FROM services WHERE id=?',(sid,)).fetchone()
  if not s: raise HTTPException(404,'Service not found')
  member(c,s['business_id'],u,('owner','manager')); c.execute('UPDATE services SET active=0 WHERE id=?',(sid,)); audit(c,u,s['business_id'],'service.archived','service',sid); return {'ok':True}
@app.post('/api/v1/businesses/{bid}/conversations')
def open_conversation(bid:str,u=U):
 if u['role']!='customer': raise HTTPException(403,'Customer account required')
 with db() as c:
  if not c.execute("SELECT 1 FROM businesses WHERE id=? AND status='active'",(bid,)).fetchone(): raise HTTPException(404,'Business not found')
  v=c.execute('SELECT * FROM conversations WHERE business_id=? AND customer_id=?',(bid,u['id'])).fetchone()
  if not v:
   cid=uid(); stamp=now(); c.execute('INSERT INTO conversations VALUES(?,?,?,\'open\',?,?)',(cid,bid,u['id'],stamp,stamp)); v=c.execute('SELECT * FROM conversations WHERE id=?',(cid,)).fetchone()
  return dict(v)
@app.get('/api/v1/conversations')
def conversations(u=U):
 with db() as c:
  if u['role']=='customer': rows=c.execute('SELECT v.*,b.name business_name FROM conversations v JOIN businesses b ON b.id=v.business_id WHERE customer_id=? ORDER BY last_message_at DESC',(u['id'],)).fetchall()
  else: rows=c.execute('SELECT v.*,b.name business_name,u.name customer_name FROM conversations v JOIN businesses b ON b.id=v.business_id JOIN users u ON u.id=v.customer_id JOIN memberships m ON m.business_id=v.business_id AND m.user_id=? AND m.active=1 ORDER BY last_message_at DESC',(u['id'],)).fetchall()
  return [dict(r) for r in rows]
def conversation_access(c,cid,u):
 v=c.execute('SELECT * FROM conversations WHERE id=?',(cid,)).fetchone()
 if not v: raise HTTPException(404,'Conversation not found')
 if u['id']!=v['customer_id']: member(c,v['business_id'],u)
 return v
@app.get('/api/v1/conversations/{cid}/messages')
def messages(cid:str,u=U):
 with db() as c:
  conversation_access(c,cid,u); return [dict(r) for r in c.execute('SELECT m.*,u.name sender_name FROM messages m JOIN users u ON u.id=m.sender_id WHERE conversation_id=? ORDER BY created_at',(cid,)).fetchall()]
@app.post('/api/v1/conversations/{cid}/messages')
def send_message(cid:str,x:MessageIn,u=U):
 with db() as c:
  conversation_access(c,cid,u); mid=uid(); stamp=now(); body=x.body.strip(); c.execute('INSERT INTO messages VALUES(?,?,?,?,?)',(mid,cid,u['id'],body,stamp)); c.execute('UPDATE conversations SET last_message_at=? WHERE id=?',(stamp,cid)); return {'id':mid,'conversation_id':cid,'sender_id':u['id'],'sender_name':u['name'],'body':body,'created_at':stamp}
@app.get('/api/v1/appointments')
def appointments(u=U):
 with db() as c:
  if u['role']=='customer': rows=c.execute('SELECT a.*,b.name business_name,b.address FROM appointments a JOIN businesses b ON b.id=a.business_id WHERE a.customer_id=? ORDER BY start_at DESC',(u['id'],)).fetchall()
  else: rows=c.execute('SELECT a.*,b.name business_name,cu.name customer_name FROM appointments a JOIN businesses b ON b.id=a.business_id JOIN users cu ON cu.id=a.customer_id JOIN memberships m ON m.business_id=a.business_id AND m.user_id=? AND m.active=1 ORDER BY start_at',(u['id'],)).fetchall()
  return [dict(r) for r in rows]
@app.get('/api/v1/businesses/{bid}/availability')
def availability(bid:str,service_id:str,date:str=Query(...,pattern=r'^\d{4}-\d{2}-\d{2}$')):
 try: day=datetime.fromisoformat(date).date()
 except ValueError: raise HTTPException(422,'Invalid date')
 with db() as c:
  b=c.execute("SELECT * FROM businesses WHERE id=? AND status='active'",(bid,)).fetchone(); s=c.execute('SELECT * FROM services WHERE id=? AND business_id=? AND active=1',(service_id,bid)).fetchone()
  if not b or not s: raise HTTPException(404,'Business or service not found')
  tz=ZoneInfo(b['timezone']); cursor=datetime.combine(day,datetime.strptime(b['open_time'],'%H:%M').time(),tz); close=datetime.combine(day,datetime.strptime(b['close_time'],'%H:%M').time(),tz); dur=timedelta(minutes=s['duration']); lower,upper=day_utc_bounds(day,tz); busy=[(datetime.fromisoformat(r['start_at']).astimezone(tz),datetime.fromisoformat(r['end_at']).astimezone(tz)) for r in c.execute("SELECT start_at,end_at FROM appointments WHERE business_id=? AND status IN ('confirmed','cancel_requested') AND start_at<? AND end_at>?",(bid,upper,lower)).fetchall()]; slots=[]
  while cursor+dur<=close:
   end=cursor+dur
   if not any(cursor<e and end>st for st,e in busy): slots.append(cursor.isoformat())
   cursor+=timedelta(minutes=30)
  return {'business_id':bid,'service_id':service_id,'date':date,'timezone':b['timezone'],'slots':slots}
@app.post('/api/v1/appointments/requests')
def create_appointment(x:BookingIn,u=U,idempotency_key:str|None=Header(default=None,alias='Idempotency-Key')):
 if u['role']!='customer': raise HTTPException(403,'Customer account required')
 with db() as c:
  if idempotency_key:
   cached=c.execute('SELECT response FROM idempotency_keys WHERE key=? AND user_id=? AND scope=?',(idempotency_key,u['id'],'booking.create')).fetchone()
   if cached: return json.loads(cached['response'])
  b=c.execute("SELECT * FROM businesses WHERE id=? AND status='active'",(x.business_id,)).fetchone(); s=c.execute('SELECT * FROM services WHERE id=? AND business_id=? AND active=1',(x.service_id,x.business_id)).fetchone()
  if not b or not s: raise HTTPException(404,'Business or service not found')
  tz=ZoneInfo(b['timezone']); start=x.start_at.astimezone(tz) if x.start_at.tzinfo else x.start_at.replace(tzinfo=tz); end=start+timedelta(minutes=s['duration'])
  if start.time()<datetime.strptime(b['open_time'],'%H:%M').time() or end.time()>datetime.strptime(b['close_time'],'%H:%M').time(): raise HTTPException(409,'The requested time is outside business hours')
  st=start.astimezone(timezone.utc).isoformat(); en=end.astimezone(timezone.utc).isoformat()
  if c.execute("SELECT 1 FROM appointments WHERE business_id=? AND status IN ('confirmed','cancel_requested') AND start_at<? AND end_at>?",(x.business_id,en,st)).fetchone(): raise HTTPException(409,'That time was just booked. Choose another available slot.')
  aid=uid(); stamp=now(); c.execute('INSERT INTO appointments VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(aid,x.business_id,u['id'],s['id'],st,en,b['timezone'],'requested',x.note,s['name'],s['duration'],s['price'],stamp,stamp)); c.execute('INSERT INTO appointment_history VALUES(?,?,?,?,?,?,?)',(uid(),aid,None,'requested',u['id'],'Request submitted',stamp)); notify(c,b['owner_id'],'New booking request',f"{u['name']} requested {s['name']}.",'booking.requested')
  result={'id':aid,'business_id':b['id'],'business_name':b['name'],'service_name':s['name'],'start_at':st,'end_at':en,'timezone':b['timezone'],'status':'requested','message':'Request received. Your appointment is not confirmed yet.'}
  if idempotency_key: c.execute('INSERT INTO idempotency_keys VALUES(?,?,?,?,?)',(idempotency_key,u['id'],'booking.create',json.dumps(result),stamp))
  return result
def transition(aid,u,status,reason=''):
 with db() as c:
  a=c.execute('SELECT * FROM appointments WHERE id=?',(aid,)).fetchone()
  if not a: raise HTTPException(404,'Appointment not found')
  if u['id']==a['customer_id'] and status in ('cancelled','cancel_requested'): pass
  else: member(c,a['business_id'],u,('owner','manager'))
  allowed={'confirmed':('requested','pending_approval','reschedule_requested'),'rejected':('requested','pending_approval'),'cancelled':('confirmed','requested','pending_approval','cancel_requested'),'cancel_requested':('confirmed',),'completed':('confirmed',),'no_show':('confirmed',)}
  if a['status'] not in allowed[status]: raise HTTPException(409,f"Cannot change {a['status']} to {status}")
  if status=='confirmed' and c.execute("SELECT 1 FROM appointments WHERE business_id=? AND id<>? AND status IN ('confirmed','cancel_requested') AND start_at<? AND end_at>?",(a['business_id'],aid,a['end_at'],a['start_at'])).fetchone(): raise HTTPException(409,'Another confirmed appointment now occupies this time')
  stamp=now(); c.execute('INSERT INTO appointment_history VALUES(?,?,?,?,?,?,?)',(uid(),aid,a['status'],status,u['id'],reason,stamp)); c.execute('UPDATE appointments SET status=?,updated_at=? WHERE id=?',(status,stamp,aid)); audit(c,u,a['business_id'],'appointment.'+status,'appointment',aid)
  title={'confirmed':'Appointment confirmed','rejected':'Appointment update','cancelled':'Appointment cancelled','cancel_requested':'Cancellation request received','completed':'Appointment completed','no_show':'Appointment update'}[status]; text={'confirmed':f"Your {a['service_name']} appointment is confirmed.",'rejected':reason or 'The business could not accept this request.','cancelled':'Your appointment has been cancelled.','cancel_requested':'Your cancellation request has been sent to the business.','completed':'Your appointment is marked complete.','no_show':'The business marked this appointment as a no-show.'}[status]; notify(c,a['customer_id'],title,text,'booking.'+status)
  if status=='cancel_requested':
   owner=c.execute('SELECT owner_id FROM businesses WHERE id=?',(a['business_id'],)).fetchone(); notify(c,owner['owner_id'],'Cancellation request',f"A customer asked to cancel {a['service_name']}.",'booking.cancel_requested')
  return {**dict(a),'status':status,'updated_at':stamp}
@app.post('/api/v1/appointments/{aid}/approve')
def approve(aid:str,x:Decision,u=U): return transition(aid,u,'confirmed',x.reason)
@app.post('/api/v1/appointments/{aid}/reject')
def reject(aid:str,x:Decision,u=U): return transition(aid,u,'rejected',x.reason)
@app.post('/api/v1/appointments/{aid}/cancel')
def cancel(aid:str,x:Decision,u=U):
 with db() as c:
  a=c.execute('SELECT * FROM appointments WHERE id=?',(aid,)).fetchone()
  if not a: raise HTTPException(404,'Appointment not found')
  if u['id']!=a['customer_id']: member(c,a['business_id'],u,('owner','manager'))
  customer_request=u['id']==a['customer_id'] and a['status']=='confirmed'
 return transition(aid,u,'cancel_requested' if customer_request else 'cancelled',x.reason)
@app.post('/api/v1/appointments/{aid}/complete')
def complete(aid:str,u=U): return transition(aid,u,'completed')
@app.post('/api/v1/appointments/{aid}/no-show')
def no_show(aid:str,u=U): return transition(aid,u,'no_show')
@app.post('/api/v1/businesses/{bid}/schedule-reviews/generate')
def generate_review(bid:str,target_date:str|None=None,u=U):
 with db() as c:
  member(c,bid,u,('owner','manager')); b=c.execute('SELECT * FROM businesses WHERE id=?',(bid,)).fetchone()
  if not b: raise HTTPException(404,'Business not found')
  tz=ZoneInfo(b['timezone']); day=target_date or (datetime.now(tz).date()+timedelta(days=1)).isoformat()
  try: deadline=datetime.combine(datetime.fromisoformat(day).date()-timedelta(days=1),datetime.strptime('17:00','%H:%M').time(),tz).isoformat()
  except ValueError: raise HTTPException(422,'target_date must use YYYY-MM-DD')
  rev=c.execute('SELECT * FROM schedule_reviews WHERE business_id=? AND target_date=?',(bid,day)).fetchone()
  if not rev:
   rid=uid(); c.execute("INSERT INTO schedule_reviews(id,business_id,target_date,generated_at,deadline_at,status) VALUES(?,?,?,?,?,'pending')",(rid,bid,day,now(),deadline)); rev=c.execute('SELECT * FROM schedule_reviews WHERE id=?',(rid,)).fetchone(); notify(c,b['owner_id'],'Schedule ready to review',f'Review appointments for {day} before 5:00 PM.','schedule.review')
  local_date=datetime.fromisoformat(day).date(); lower,upper=day_utc_bounds(local_date,tz)
  items=[dict(r) for r in c.execute('SELECT a.*,cu.name customer_name FROM appointments a JOIN users cu ON cu.id=a.customer_id WHERE a.business_id=? AND a.start_at>=? AND a.start_at<? ORDER BY a.start_at',(bid,lower,upper)).fetchall()]
  return {'review':dict(rev),'appointments':items,'summary':{'total':len(items),'pending':sum(a['status'] in ('requested','pending_approval') for a in items),'confirmed':sum(a['status']=='confirmed' for a in items)}}
@app.get('/api/v1/businesses/{bid}/schedule-reviews')
def reviews(bid:str,u=U):
 with db() as c: member(c,bid,u); return [dict(r) for r in c.execute('SELECT * FROM schedule_reviews WHERE business_id=? ORDER BY target_date DESC LIMIT 30',(bid,)).fetchall()]
@app.get('/api/v1/notifications')
def notifications(u=U):
 with db() as c: return [dict(r) for r in c.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100',(u['id'],)).fetchall()]
@app.post('/api/v1/notifications/{nid}/read')
def read_notification(nid:str,u=U):
 with db() as c:
  result=c.execute('UPDATE notifications SET read_at=? WHERE id=? AND user_id=?',(now(),nid,u['id']))
  if not result.rowcount: raise HTTPException(404,'Notification not found')
  return {'ok':True}

