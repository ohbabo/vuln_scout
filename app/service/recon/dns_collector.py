import socket,os
import logging
from urllib.parse import urlparse
import sqlite3
from contextlib import contextmanager
import time
log =logging.getLogger(__name__)
from pathlib import Path
import json


class dns_ip:


    def __init__(self,urls:list[str],t_domain:str):

        self.urls = urls

        self.DIR  = Path(os.getcwd()) / "data/db/ips"
        self.DIR.mkdir(exist_ok=True,parents=True)
        self.DIR_DB_file = Path(self.DIR)/"ips.db"
        self.t_domain = t_domain
        self.db_init()

        self.ttl = 24*60*60

    def _now(self)->int:
        
        return int(time.time())

    def _expired(self,e_time:int):

        if self._now() - e_time > self.ttl:

            return True
        
        return False


        



    @contextmanager
    def db_conn(self):

        
        conn = sqlite3.connect(str(self.DIR_DB_file))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        
        finally:
            conn.close()
 
    def db_init(self):

        
        with self.db_conn() as  conn:

            cur = conn.cursor() #커서를 불러온다
        
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_list(
                t_domain TEXT PRIMARY KEY,
                save_at INTEGER NOT NULL,
                ips TEXT NOT NULL
                )
                """ 
            )

            conn.commit()

    
    def db_write(self,ips:set[str]):
        
        ips_json = json.dumps(sorted(ips),ensure_ascii=False)

        with self.db_conn() as conn:

            cur = conn.cursor()

            cur.execute("""
            INSERT INTO ip_list(t_domain,save_at,ips) VALUES(?,?,?) ON CONFLICT (t_domain) DO UPDATE SET save_at =excluded.save_at,ips = excluded.ips
            """,(self.t_domain,self._now(),ips_json))

        
            conn.commit()

    def db_read(self)-> set[str]:


        with self.db_conn() as conn:

            cur = conn.cursor()

            cur.execute("""
            
            SELECT t_domain,save_at,ips FROM ip_list where t_domain = ? 
            """,(self.t_domain,))

            row = cur.fetchone()
            if row is None:

                return None

            if self._expired(row["save_at"]):
                
                return None
            
            ips_list = json.loads(row["ips"])

            return set(ips_list)


         
    def urls_host_convert(self)->list[str]:

        out : set[str] = set()

        for url in self.urls:

            url = url.strip()

            if url :
                if "://"not in url:

                    url = "https://"+url



            p_url=urlparse(url)

            host = p_url.hostname

            if host:

                out.add(host)

        
        return sorted(out)


    def host_ip_convert(self,hosts:list[str])->dict[str,set[str]]:

            

        out ={}
            
            
        for host in hosts:

            ips : set[str] = set()
            try:
                info=socket.getaddrinfo(host,None) 
                #info list타입 

            except socket.gaierror as e:

                log.info("DNS not found %r (%s)",host,e)    
                continue
    
            except Exception as e :

                log.warning("socket 오류 %r (%s)",host,e)
                continue


            for _family,_cannon,_proto,_socktype,sockaddr in info:

                ip =sockaddr[0]

                ips.add(ip)

            out[host] = ips

            
        return out


    def _convert(self):

        hosts = self.urls_host_convert()
        host_ips = self.host_ip_convert(hosts)

        ips : set[str] = set()
        #for k,v in hosts_ips:
        for value in host_ips.values():
            
            ips.update(value)
            #update set에 한번에 대입
        
        return sorted(ips) #ip


    


    def discover(self):


        ips = self.db_read()

        if ips is not None:
        
            return sorted(ips)
            

        ips = self._convert()

        self.db_write(ips)
        
        return ips 


        


    def __call__(self):

      

        ips =self.discover()

        return ips






