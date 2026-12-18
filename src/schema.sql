CREATE TABLE IF NOT EXISTS tasks(
 id TEXT PRIMARY KEY, owner TEXT NOT NULL,idem TEXT, args TEXT, scenario TEXT, field TEXT,
 created INTEGER,due INTEGER,deadline INTEGER,state TEXT,request TEXT,finished INTEGER,result TEXT,answer_key TEXT,
 UNIQUE(owner,idem), UNIQUE(owner,answer_key));
CREATE TABLE IF NOT EXISTS subs(
 id TEXT PRIMARY KEY,owner TEXT,name TEXT,scenario TEXT,target TEXT,verified INTEGER,expires INTEGER,box BLOB, generation TEXT);
CREATE TABLE IF NOT EXISTS events(
 id TEXT PRIMARY KEY,task TEXT,name TEXT,body TEXT, UNIQUE(task,name));
CREATE TABLE IF NOT EXISTS deliveries(
 event TEXT,sub TEXT,generation TEXT,state TEXT,next INTEGER,n INTEGER,PRIMARY KEY(event,sub));
CREATE TABLE IF NOT EXISTS attempts(
 event TEXT,sub TEXT,n INTEGER,started INTEGER,status INTEGER,outcome TEXT,PRIMARY KEY(event,sub,n));
CREATE TABLE IF NOT EXISTS access_binding(
 id INTEGER PRIMARY KEY CHECK(id=1), principal TEXT NOT NULL, owner TEXT NOT NULL, subject TEXT);
