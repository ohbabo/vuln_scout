import json,time
from typing import Optional
from pathlib import Path
from app.service.recon.httpx_probe import Http_probe
from logging import Logger
import os
from contextlib import contextmanager
import sqlite3


class domain_collect:
   
    def __init__(self,t_domain:str):
   
        self.DIR_COLLECTOR = Path(os.getcwd()) / "data/collector" #collecotr 경로 생성
        self.DIR_COLLECTOR.mkdir(parents=True,exist_ok=True)
        self.db_dirfile = self.DIR_COLLECTOR/"collector.db" #확장자 .db 정의
        self.ttl = 24*60*60
        self.t_domain = t_domain
   
    def _now(self)-> int:
       
        return int(time.time())
      
    def _expired(self,collect_at:int) -> bool:
       
        if not collect_at:
            return True
       
        if self._now() - collect_at  < self.ttl:
            return False
       
        return True
   
    def _time_human(self,ts :int): #사람이 볼수 있는 함수 구현
       
        #구현이 잘안된점 ts
       
        time_str = time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(ts))
        #왜 time메서드에서 localtime을 써야 하는걸까.
       
        return time_str
   
    #경로 출력함수
   
    @contextmanager
    def db_conn(self):

        self.db_dirfile.parent.mkdir(exist_ok=True,parents=True)

        conn = sqlite3.connect(str(self.db_dirfile))
        conn.row_factory = sqlite3.Row

        try:
            yield conn

        finally:
            conn.close()
    
    def _db_init(self):

        with self.db_conn() as conn:

            cur = conn.cursor()

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS collector(
                
                target_domain TEXT PRIMARY KEY,
                save_at INTEGER NOT NULL,
                ttl INTEGER NOT NULL,
                expired_at INTEGER NOT NULL,
                count INTEGER NOT NULL,
                urls TEXT NOT NULL
                )
                """
            )
        
            conn.commit()

    def db_read(self):

        with self.db_conn() as conn:

            cur = conn.cursor()
            cur.execute(
                """
                SELECT target_domain,save_at,ttl,expired_at,count,urls FROM collector WHERE target_domain = ?
                """,(self.t_domain,)
            )
            row= cur.fetchone()

            if not row:

                return None

            row = dict(row)

            try:

                row["urls"] = json.loads(row["urls"])

            except :
                row["urls"] = []

            
            return row

    def db_write(self,data:list):

        with self.db_conn() as conn:

            cur = conn.cursor()

            url_json = json.dumps(data,ensure_ascii=False)

            cur.execute(
                """
                INSERT INTO collector (
                target_domain,
                save_at,
                ttl,
                expired_at,
                count,
                urls) VALUES(?,?,?,?,?,?) ON CONFLICT(target_domain)
                DO UPDATE SET target_domain = excluded.target_domain,save_at = excluded.save_at,ttl=excluded.ttl, expired_at = excluded.expired_at, count = excluded.count,
                urls = excluded.urls""",(self.t_domain,self._now(),self.ttl,self._now() + self.ttl,len(data),url_json) 
            )

            conn.commit()


    #url 로드
    def urls_load(self)->dict:
       
        data = Http_probe(self.t_domain)() # url 을 load
       
        self.db_write(data)
       
        read_data = self.db_read() 

        return read_data
    #수집기 load 일때
   

    def collect_load(self)-> dict:

        self._db_init()
        row = self.db_read()

        if  not row:

            return self.urls_load()
        
        if self._expired(row.get("save_at")):
            #row가 없을때 만료가 되 었을때
            return self.urls_load()

        return row 
        
    def __call__(self):
       
        data =self.collect_load()
       
        return data

