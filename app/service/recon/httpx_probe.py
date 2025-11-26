from bs4 import BeautifulSoup
import httpx,asyncio
from typing import Optional
from urllib.parse import urlparse,urlunparse
from .urls import Url_scan

#살아있는 url 스키마 구조로 정리

class Http_probe:

    def __init__(self,domain:str):
        
        self.domain = domain
        self.urls = None
        self.AC = httpx.AsyncClient()
        
    
    #url 정규화 그냥 할래
    """
    async def close_async(self):
        await self.AC.aclose()_
        
        """
        
    def url_scan(self):
        
        self.urls = Url_scan(self.domain)()
        

    def _url_normalize(self,url:str)->Optional[str]:
        
        if not url:
            return    None
        
        
        #url = url if "://" in url else "https://" + url
        
        
        p_url = urlparse(url)
        
        
        if not (p_url.hostname and p_url.scheme):
            return None
        
        
        
        u_url= urlunparse(p_url._replace(fragment=""))
        
        return u_url
    
    def _url_root_match(self,url:str,root:str)->bool:
        
        if not url:
            return False
            
        if not root:
            return False
            
        
        host = (urlparse(url)).hostname
        
        if not host:
            return False
            
        
        if not (host==root or host.endswith("."+root)):
            
            return False
        
        return True
    
    
    async def req_httpx(self,url:str)->dict:
        
        try:
            
            
                r = await self.AC.request("HEAD",url,follow_redirects=True) 
                
            
        except Exception :
            
            try:
            
                r = await self.AC.request("GET",url,follow_redirects=True)
                
            except Exception:
                return {
                    "ok":False,
                    "url" : url
                }
        
        ct = (r.headers.get("content-type") or "").lower()           
       
       
        if ct.startswith("text/") or ("xml" in ct) or("json" in ct) or ("javascript" in ct) or("html" in ct):
            text = r.text[:100_000]
            
        else :
            text = ""            
        
        
        return {
            "ok":True,
            "status":r.status_code,
            "final": str(r.url), # 최종이 .. url이 맞나,? 물리주소..가
            "header":dict(r.headers),
            #"text" : text
        }
               
            
    
    def _alive(self,status_code:int)->bool:
        
        return True if 0<status_code <600 else False
    
    def _header_short(self,header):
        
        l_header = {k.lower(): v for k,v in header.items()}
        
        keys = ["server","content-type","content-length","via","x-powered-by"] #x- 비표준 // powerd-by": 구동하다
     

        header_short={}
        
        for key in keys:
            
            if l_header.get(key):
                header_short[key] = l_header.get(key)
            
        
        
        return header_short
    
    """def _title(self,html)->str:
        
        if not html:
            return ""
        p_html = BeautifulSoup(html,"html.parser") # 파싱 
    
        title = p_html.find("title") # title 태그 찾기
       """ 
        
        
    
    async def probe_one(self,url:str):
        
        data = await self.req_httpx(url)
        
        
        if not data:
            return{
                "ok":False,
                "input_url" : url
            }
            
        
        return {
            "ok":data.get("ok"),
            "url": str(url),
            "final": str(data.get("final")),
            "status": data.get("status"),
            "alive": self._alive(data.get("status")),
            "header": self._header_short(data.get("header")),
            #"title":
            
        }
        
        
        
        
    async def probe(self,urls):
        
        
        async with httpx.AsyncClient() as self.AC:
            
            task =  [self.probe_one(self._url_normalize(url)) for url in urls if url]
            
            result = await asyncio.gather(*task)
            
            
        return result
    
    
    def __call__(self):
        
        if self.urls is None:
            self.url_scan()

        result = asyncio.run(self.probe(self.urls))
        
        return result
        
        

