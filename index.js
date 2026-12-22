const {neon}=require('@neondatabase/serverless');
const crypto=require('crypto');
const SEED=[["admin","admin","c376da970723514970590bfd8e146feb","eed06ff691745d45fb1bb9dc4ba7a3e1d92adb5e9b896b632fda98e6ee92f00f"],["machine01","machine","1463374ac6195da1e5b1a62767424d21","47edabfb42bcbd64b96a0d25210e702f6d42ae89fe9028d3bcb44f4e7e6d11d7"],["finishing01","finishing","c1490d384c1b179f403e7c81f18d5198","e33ff7424388a360d50f8d5cd35b81d27e0ab3189ded3ddd2f95ae49903e46db"],["viewer01","viewer","1fb0c9ad504a403588d6dd3f252ce285","16ba20ce6b5bfc4d19b72c96726248ac535e69da5adf50ce6101e4a1d01bcd2b"]];
const sql=(q,p=[])=>neon(process.env.DATABASE_URL).query(q,p);
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex');
const sign=v=>crypto.createHmac('sha256',process.env.SESSION_SECRET).update(v).digest('hex');
let ready;
async function init(){
 await sql(`create table if not exists users(username text primary key,role text not null,salt text not null,hash text not null)`);
 await sql(`create table if not exists entries(id serial primary key,section text not null,day date not null,hour int not null,unit text not null,blk int not null,target int not null,achieved int not null,loss_min int not null default 0,reason text default '',approved boolean default false,by_user text,unique(section,day,hour,unit,blk))`);
 await sql(`create table if not exists targets(id serial primary key,section text,blk int,target int,from_day date)`);
 await sql(`create table if not exists logs(id serial primary key,at timestamptz default now(),who text,what text)`);
 for(const u of SEED) await sql(`insert into users values($1,$2,$3,$4) on conflict do nothing`,u);
}
const int=(v,min,max)=>{const n=Number(v);if(v===''||!Number.isInteger(n)||n<min||n>max)throw Error(`Enter a number from ${min} to ${max}`);return n};
const day=v=>{if(!/^\d{4}-\d\d-\d\d$/.test(v))throw Error('Choose a date');return v};
module.exports=async(req,res)=>{
 const out=(c,d)=>res.status(c).json(d);
 try{
  if(!process.env.DATABASE_URL||!process.env.SESSION_SECRET) return out(500,{error:'Add DATABASE_URL and SESSION_SECRET in Vercel, then redeploy'});
  await (ready||=init().catch(e=>{ready=null;throw e}));
  const url=new URL(req.url,'http://x'),path=url.searchParams.get('p')||url.pathname.replace('/api/',''),b=req.body||{};
  const cookie=v=>res.setHeader('Set-Cookie',`s=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${v?43200:0}`);
  if(path==='login'){
   const [u]=await sql(`select * from users where username=$1`,[String(b.username||'')]);
   if(!u||hash(String(b.password||''),u.salt)!==u.hash) return out(401,{error:'Wrong username or password'});
   const v=`${u.username}.${Date.now()+43200000}`;cookie(`${v}.${sign(v+u.hash)}`);return out(200,{});
  }
  if(path==='logout'){cookie('');return out(200,{})}
  const [name,exp,mac]=((req.headers.cookie||'').match(/(?:^|; )s=([^;]+)/)?.[1]||'').split('.');
  const [me]=await sql(`select * from users where username=$1`,[name||'']);
  if(!me||+exp<Date.now()||mac!==sign(`${name}.${exp}`+me.hash)) return out(401,{error:'Please log in'});
  const admin=me.role==='admin';
  const can=s=>admin||me.role===s;
  const log=w=>sql(`insert into logs(who,what) values($1,$2)`,[me.username,w]);
  if(path==='me') return out(200,{username:me.username,role:me.role});
  if(path==='data'){
   const from=day(url.searchParams.get('from')),to=day(url.searchParams.get('to'));
   return out(200,{
    entries:await sql(`select *,to_char(day,'YYYY-MM-DD') as day from entries where day between $1 and $2 order by entries.day desc,hour,unit`,[from,to]),
    targets:await sql(`select section,blk,target,to_char(from_day,'YYYY-MM-DD') as from_day from targets order by targets.from_day desc,id desc`),
    workers:(await sql(`select distinct unit from entries where section='finishing' order by unit`)).map(r=>r.unit),
    logs:admin?await sql(`select * from logs order by id desc limit 50`):[],
    users:admin?await sql(`select username,role from users order by role`):[]});
  }
  if(req.method!=='POST') return out(405,{error:'Not allowed'});
  if(path==='entry'){
   const s=b.section;
   if(!['machine','finishing'].includes(s)||!can(s)) return out(403,{error:'You cannot enter this data'});
   const d=day(b.day),hour=int(b.hour,0,23),blk=int(b.blk,7400,20000);
   const unit=s==='machine'?String(int(b.unit,1,9)):String(b.unit||'').trim().replace(/\s+/g,' ').slice(0,60);
   if(!unit) throw Error('Enter the worker name');
   const [old]=s==='finishing'?await sql(`select unit from entries where section='finishing' and lower(unit)=lower($1) limit 1`,[unit]):[];
   const name=old?old.unit:unit;
   const target=int(b.target,1,100000);
   const done=int(b.achieved,0,100000),loss=int(b.loss_min||0,0,60);
   await sql(`insert into entries(section,day,hour,unit,blk,target,achieved,loss_min,reason,by_user) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) on conflict(section,day,hour,unit,blk) do update set target=$6,achieved=$7,loss_min=$8,reason=$9,approved=false,by_user=$10`,[s,d,hour,name,blk,target,done,loss,String(b.reason||'').slice(0,200),me.username]);
   await log(`Saved ${s} ${name}, BLK ${blk}, ${d} ${hour}:00 = ${done}, loss ${loss}`);return out(200,{});
  }
  if(!admin) return out(403,{error:'Only the admin can do this'});
  if(path==='target'){
   if(!['machine','finishing'].includes(b.section)) throw Error('Choose a section');
   await sql(`insert into targets(section,blk,target,from_day) values($1,$2,$3,$4)`,[b.section,int(b.blk,7400,20000),int(b.target,1,100000),day(b.from_day)]);
  }else if(path==='approve') await sql(`update entries set approved=true where id=$1`,[int(b.id,1,2e9)]);
  else if(path==='delete') await sql(`delete from entries where id=$1`,[int(b.id,1,2e9)]);
  else if(path==='password'){
   if(String(b.password).length<8) throw Error('Use at least 8 characters');
   const salt=crypto.randomBytes(16).toString('hex');
   await sql(`update users set salt=$2,hash=$3 where username=$1`,[b.username,salt,hash(String(b.password),salt)]);
  }else return out(404,{error:'Not found'});
  await log(`${path} ${b.id||b.username||'BLK '+b.blk}`);out(200,{});
 }catch(e){out(400,{error:e.message})}
};
