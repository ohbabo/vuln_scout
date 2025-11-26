import re,json,time,os
from pathlib import Path
from urllib.parse import urlparse,urlunparse
from typing import Optional,Iterable
import xml.etree.ElementTree as ET
from .passive import Subdomains_cache

try:
    import requests

except:
    requests = None
    
    
    
class Url_scan:
    
    def __init__(self,t_domain:str):
        
        self.t_domain = t_domain
        #self.s_domains = s_domains
        
        self.URL_DIR = Path(os.getcwd()) / "data/url"
        self.URL_DIR.mkdir(parents=True,exist_ok=True)
        self.ttl = 2*24*60*60
        self.url=re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]{2,63}$",re.IGNORECASE)
        
        self.cache_path = self.URL_DIR / f"urls_final_{self.t_domain}.json"
    def _url_form(self,url:str)->bool:
        
        if not self.url.fullmatch(url):
            return False    
        
        return True      
        
    def _now(self):
        
        return time.time()
    
    def _expired(self,save_time:int) ->bool:
        
        if not save_time :
            return True
        
        if self._now() - save_time >= self.ttl:
            return True
        
        return False 
    
        
        
        
    def _url_normalize(self,url:str)->Optional[str]:
        
        if not url:
            return None
        
        
        u = urlparse(url)
        
        if not u.hostname:
            return None
        
        
        a = urlunparse(u._replace(fragment=""))
        
        return a
        
        
    
    def _url_match(self,url:str):
        
        if not self.t_domain:
            return False
        
        t_domain = self.t_domain.lower()
        
        if not url:
            return False
        
        
        parse = urlparse(url)
        
        host = (parse.hostname or "").lower()
       
        return bool(host and (host==t_domain or host.endswith("."+t_domain)))
            
        
    
    
    def _url_set(self,urls:Iterable[str]):
        
        set_url = set(urls)
        sorted_url = sorted(set_url)
        
        return sorted_url
    
    
    def _save_url(self,osint_name:str,urls:Iterable[str]):
        
        self.url_file =Path(f"{self.URL_DIR}/urls_{osint_name}_{self.t_domain}.json")
        
        data={
         "save_time":self._now(),
         "t_domain": self.t_domain,
         "url_list": list(urls),
         "alive" :   self.ttl
         
        }
        
        json_data = json.dumps(data,indent=2,ensure_ascii=False)
        
        self.url_file.write_text(json_data,encoding="utf-8")
    
    def _save_final(self,urls:Iterable[str]):
        
        data={
         "save_time":self._now(),
         "t_domain": self.t_domain,
         "url_list": list(urls),
         "alive" :   self.ttl
         
        }
        
        json_data = json.dumps(data,indent=2,ensure_ascii=False)
        
        self.cache_path.write_text(json_data,encoding="utf-8")
        
    
    def  _load_url(self)->list[str]:
        
        try:
            if  self.cache_path.exists():
            
            
            
                data =json.loads(self.cache_path.read_text(encoding="utf-8"))
            
            
                if not self._expired(data.get("save_time")) :
            
                    return data.get("url_list") or []
        
        except Exception:
            pass
        
        
        
        urls = self._all_url() 
        
        self._save_final(urls)

        return urls
    
    
    #-------------- url  스캔 영역
    
    def url_urlscan(self):
        
        
        base= "https://urlscan.io/api/v1/search/"    

        params= {"q":self.t_domain,"size":300,"page":1}
        
        
        if not requests:
            return []
            
        try:
            data = requests.get(url=base,params=params,timeout=30)
            data.raise_for_status()
        except Exception:
            return []
        
        data = data.json()
        
        results = data.get("results",[])
        
        urls = []
        for result in results:
        
            page = (result.get("page")or {}) # page 최종 리다이렉트 지점
            task = (result.get("task") or {}) # task 시작지점
            
            #해킹할때 대부분 멀웨어 취약점이 최종 리다이렉트 지점에만 있음 그래서 page만 모으기,page task url 둘다모으기 판단하면된다.
            #여기서는   page만 모을거다. 

            u = (page.get("url") or task.get("url") or "").strip().lower()
        
            
            
            if u:
                urls.append(u)
      

        urls =self._url_set(urls)
        return urls
    
    #인터넷 아카이브
    def url_wayback(self)->list[str]:
        
        if not requests:
            return []
        
        base = "https://web.archive.org/cdx/search/cdx"
        
        params = {"url":f"*.{self.t_domain}/*","output":"json","fl":"original","limit":500}
        
        
        data = requests.get(url=base,params=params,timeout=30)
        
        data.raise_for_status()
        
        data= data.json() or []
        data =data[1:]
        
        
        
        u=[]
        
        for r in data:
            if not r:
                continue
            
            s = str(r[0]).strip().lower()
            
            if s:
                u.append(s)
        return  u
    
    
    def url_robot_txt(self,sub_domain:list[str])->list[str]:
        
        
        if not requests:
            return []
        
        domains = set(list(sub_domain)+[self.t_domain])
        
        
        
        sitemap_urls=[]
        urls = []
        for domain in domains:
            
            #호스트
        
            sitemap_url =f"https://{domain}/robots.txt"
            
            try:
                resp = requests.get(sitemap_url,timeout=15)
            except Exception:
                continue
            
            
            
            for line in resp.text.splitlines():
                
                line =line.lower().strip()
                if line.startswith("sitemap:"):
                     sitemap_urls.append(line.split(":",1)[1])
                     
        
    
    
        for xml_url in sitemap_urls:
            
            try:
            
                resp_xml = requests.get(xml_url,timeout = 15)
                
                xml_data = ET.fromstring(resp_xml.text)
                
                
                for n in xml_data.findall(".//{*}url/{*}loc"):
                
                    url_loc =(n.text or "").strip().lower()
                    if url_loc:
                        urls.append(url_loc)
                        
            
            except Exception:
                continue
            
        
        return urls
            
            
        
        
    def _all_url(self):
        
        
        all_url = []
        scan_url =self.url_urlscan()
        
        if scan_url:
            
            self._save_url("url_scan",scan_url)
            all_url.extend(scan_url)
            
        
        way_back = self.url_wayback()
        
        if way_back:
            self. _save_url("wayback",way_back)
            all_url.extend(way_back)
            
            
        #url_robot -> xml 서브도메인 필요
        
        s_domains= Subdomains_cache(self.t_domain)()
            
            
        robot_xml_data = self.url_robot_txt(s_domains)
        
        if robot_xml_data:
            self._save_url("robot_xml",robot_xml_data)
            all_url.extend(robot_xml_data)
            
        
        #url 정리
        #중복정리 정렬
        url = self._url_set(all_url)
        
        #도메인(form)규칙 확인
        
        #url = self._url_form(url)
        
        
        final_url = []
        #타겟 도메인 확인
        for line in url:
            
            host = (urlparse(line).hostname or "").lower()
            
            if self._url_match(line) and self._url_form(host):
                
                url_nor= self._url_normalize(line)
                
                if url_nor:   
                    final_url.append(url_nor)
        
        
        
        return self._url_set(final_url)
    
    
    
    def discover(self):
        
        urls=self._load_url()
            
        self._save_url("final_url",urls)
        
        return urls
        
        
        
    
    def __call__(self):
        
        urls = self.discover()
        return urls
    
        
        
        
        
        
        
        
            
            
        