
import json,time
from typing import Optional,Any
from app.service.collector import domain_collect
from pathlib import Path
from logging import Logger,warning
import os
from contextlib import contextmanager
import sqlite3
import ipaddress
from app.recon.collector import domain_collect
from app.utils.dns_collector import dns_ip
import requests


class enrich_shodan: #풍부한 데이터

    def __init__(self,t_donmain:str):

        #db 주소 설정

        self.DIR  = f"data/db/enrich"
        self.DIR.mkdir(exist_ok=True,parents=True)
        self.DIR_DB_file = Path(self.DIR)/"shdoan.db"
        self.t_domain = t_donmain
        

        self.mem_ip :dict[str,dict[str,Any]]
    

        ttl =24*60*60
        # ttl 설정


    def _now(self)->int: #현재시간

            return int(time.time())

        
    def _iso(self)->int: #국제표준시간 gmt

            
            return time.strftime("%Y:%M:%d %H:%m:%S",time.gmtime(self._now()))

            
        
    def _expired(self,at_time:int)-> bool: #만료시간


            if self._now() - at_time > self.ttl:

                return True

            return False

        
    def _domain_norm(self):

            return self.t_domain.lower.strip() #domain 양쪽 공백 제거

#------------------------------------------------------------------------- DB 파트     

    @contextmanager
    def db_conn (self):

            conn = sqlite3.connect(str(self.DIR_DB_file))

            try:
                yield conn


            finally:
                conn.close()


    def db_init(self):

            with self.db_conn as conn:


                conn.row_factory = sqlite3.Row 
                cur = conn.cursor()
                
                cur.execute("""
                
                CREATE TABLE enrich_shodan IF NOT EXISTS(
                t_domain TEXT PRIMARY KEY,
                save_at int NOT NULL,
                count int NOT NULL,
                json_data TEXT NOT NULL
                )
                """)

                conn.commit()

    def db_read(self):

            with db_conn as conn:

                cur = conn.cursor()

                cur.execute("""

                SELECT t_domain,save_at,count,json_data FROM enrich_shodan where t_domain=? """,(self._domain_norm()))


                row = cur.fetchone()

                if row is not None:

                    return None

                if not row and self.expired_at(row["save_at"]):

                    return None

                dict_row = dict(row)

                dict_row["json_data"] = json.loads(dict_row["json_data"]) #load랑 dump가 헷갈려

            return dict_row

    def db_write(self,json_data:dict):

            with db_conn as conn:

                cur = conn.cursor()
                str_data = json.dumps(json_data,ensure_ascii=False)

                cur.execute("""
                    INSERT INTO enrich_shodan (t_domain,save_at,count,json_data) values(?,?,?,?) 
                    ON CONFLICT (t_domain) UPDATE SET save_at = excluded.save_at,count= excluded.count,json_data = excluded.json_data
                """,(self._domain_norm(),self._now(),len(str_data),str_data))


                conn.commit()

    
#shodan api----------------------------------------------------------------
    def shodan_request(self,ip:str,timeout_d : int = 8, trired : int =3, wait : int =1): #타임아웃,시도,대기

            url_base  = f"https://shodan/host/{ip}"

            for i in range(trired):

                r = requests.get(url_base,timeout=timeout_d,trired=trired,wait = wait)

                sc = r.status_code

                if sc == 200:

                    return r.json()

                if sc == 404:
                    return {"not_found":True,"ip":ip}


                if sc == (423,409) and 500<=sc <600:

                    continue
            

                r.raise_for_status() # 400~600 예외시킴
            

            return None

        #차트시트 보면서 구조 잡아야함 api 딕셔너리로 내일 !
    def  summairze_host(self,data:dict)->dict:

      
        if data.get("not_found"):

            return{
                "ip" : None,
                "isp" : None,
                "org" : None,
                "asn" : None,
                "domain": [],
                "hostname":[],
                "open_port":None,
                "data": [],
                "geo": {},
                "tags": ["shodan_not_found"],
                "_shodan":{dict}}

        loc  = data.get("location") or {}
        return{

                "ip": data.get("ip"), #문자열 ip (선호)
                "ips" : data.get("ips") or data.get("ip_str"), #정수 ip
                "org" : data.get("org"), #조직명
                "asn" : data.get("asn"), # 자율시스템 번호
                "hostname" : data.get("hostname") or [],
                "open_port" : data.get("port") or [], #열린 포트
                "data": data.get("data") or [],
                "geo" :  {"latitude":loc.get("latitude") ,"longitude":loc.get("longitude"),"country":loc.get("country"),"city":loc.get("city")}, #정보 수집 할떄 서버 국제 지리적 위치 (위경도)
                "last_update": data.get("last_update"),
                "tag": data.get("tags"),
            }   

        
    def summairze_service(self,raw:dict): #중요함  

        out = []


        for b in raw.get("data"):

            svc = []
            svc = { "port":b.get("port"),"transport":b.get("transport"),"product":b.get("product"),
            "version":b.get("version")
            }

            http = raw.get("http")


            if isinstance(http,dict) and http["title"] is not None:

                svc["http_title"] = http["title"]

            if b.get("port"):

                out.aapend({k:v for k, v in svc.items() if v is not None})

        return out


    def ip_literal(self,ip:str):

        ip_str = ip.strip()

        #ip 안되는 형태  처음과 끝이 [] 감싸진 형태

        if ip_str.startswith("[") :  #첫부분 괄호

            end= ip_str.find("]") # 닫는괄호 index 받기

            if end != -1: # -1이 아닐때

                host = ip_str[1:end]

                rest = ip_str[end+1:]

                ip_str= host

            
            else:
                ip_str = ip_str[1:]

            
        
        
        #만약  ":" 이런 콜론 형태가 있는 경우 전처리
        if ":" in ip_str and ip_str.count(":")==1:

            ip_str = ip_str.split(":")[0]




        sucess_ip = ipaddress.ip_address(ip_str)
        return sucess_ip


#흐름

#DB 저장 단위 도메인
#ip_mem 저장 단위 ip

    def write_mem(self,ip:str,summary:dict):


        self.mem_ip[ip] = {"at":self._now(),"summary":summary}

    def read_mem(self,ip:str):


        mem = self.mem_ip["ip"]
        if self.expired_at( mem.get("at")):

            return None

        return mem["summary"]

    
    def shodan_host(self,ip:str):

        #ip 캐시


        ip_data = self.read_mem(ip)

        if ip_data is not None:

            out =dict(ip_data)


            out["iso"] = self._iso()

            return out

        ip_data = self.shodan_request(ip)

        if not ip_data:

            return {"ip":ip,"_meta":{"success":False,"iso":self._iso()}}


        summ = self.summairze_host(ip_data) #요약본

    
        if not ip_data["not_found"]: #존재할 경우


            data =  self.summairze_service(ip_data)

            summ["service"] = data

            self.write_mem(ip,summ)

            return {"ip":ip,"summarize":summ,"_meta":{"suceess":True,iso:self._iso()}}

    

    def ensure_enrich_ips(self,ips:str): # ip들 for문


        out = {}

        for ip in ips:

            try:
                data = self.shodan_host(host)

                out[ip] = data

            except Exception as e:

                warning("skip %r :%s",ip,e)

        return out


    def build_enrich(self,ips:list[str]):


        #db 캐시 봐야함
        data =self.db_read()

        uniq_ips  = sorted(uniq_ips)

        if data is None:
            
            enrich_data = self.ensure_enrich_ips(uniq_ips)
            self.db_write(enrich_data)

        
        return out # 최종임



    def collecotr_load(self):

        dc = domain_collect(self.t_domain)

        urls = dc.get("urls")

        return urls
    
    def dns_collector(self,urls):

        ips = dns_ip(urls)

        return ips

    def convert_urls_ips (self):

        urls = self.collecotr_load()
        
        ips = self.dns_collector(urls)

        return ips


        #self.db_init() 이거 활성화는 시켜야 하는데 위치가 어디여야 하지

  
    def discover(self):

        ips = self.convert_urls_ips()

        final_data =self. ensure_enrich_ips(ips)

        return ips
            

    def __call__(self):


        ips,data = self.discover(self)

        return data 
        


        
        
 

    

        
  # port : 서비스  버젼정보
"""