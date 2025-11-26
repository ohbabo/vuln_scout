import json,os
import re
import subprocess
from pathlib import Path

try:
    import requests
except Exception:
    requests = None
    
from typing import Iterable,Optional

class Sub_domains_search:
    
    def __init__(self,domain:str):
        
        self.target_domain= domain
        self.RAW_DIR = Path(os.getcwd()) / "data/raw"
        self.RAW_DIR.mkdir(exist_ok=True,parents=True)
        
    def _which_(self,tool:str)-> bool:
        try:
            from shutil import which
            return which(tool) is not None
        
        except:
            return False
        
    def _run_(self,cmd:list[str],timeout:int=60)-> list[str] :
        
        try:
            data =subprocess.check_output(cmd,text=True,stderr=subprocess.DEVNULL,timeout=timeout)
            
            return [line.strip() for line in data.splitlines() if line.strip()]
        
        except:
            return []
        
    
    def _target_normalize_match(self,subdomain:str)-> Optional[str]:
        
        s1 =subdomain.lower()        
        s2 = s1.lstrip(".*")
        s2 = s2.rstrip(".")
        
        if not s2:
            return None
        
        #s2    아닐때 (s2가 타겟 도메인인가? or s2끝부분이 타겟 도메인인가?)
        if not(s2==self.target_domain or s2.endswith("."+self.target_domain)):
            return None
        
         
        data = re.sub(r"[^a-z0-9._-]","",s2)
        
        return data
    
    def _depu_(self,domains:Iterable[str])->list[str]:
        
        d1=set(domains)
        d2=sorted(d1)
        
        return d2
    
    
    def _save_raw(self,tool:str,subdomains:Iterable[str])-> Path:
        
        path = Path(f"{self.RAW_DIR}/{tool}_{self.target_domain}")
        try:
            
            data = json.dumps(list(subdomains),indent=2,ensure_ascii=False) #ensure 보장하라
            
            path.write_text(data,encoding="utf-8")
        

        except Exception:
            pass
        
        return path 

    def from_subfinder(self)->list[str]:
        
        if not self._which_("subfinder"):
            return []
        
        
        cmd = ["subfinder","-d",self.target_domain,"-silent"]
        data = self._run_(cmd)
        
        return data
    
    def from_amass(self)->list[str]:
        if not self._which_("amass"):
            return []
        
        cmd = ["amass","enum","-passive","-d",self.target_domain,"-silent"]
        
        data = self._run_(cmd)
        
        return data
    
    def from_crt(self)->list[str]:
        
        if requests is None:
            return [] 
        try:
            data = requests.get("https://crt.sh/",params={"q":self.target_domain,"output":"json"})
            data.raise_for_status()
            json_data = data.json()
            
        except:
            return []
        
        if isinstance(json_data,dict):
            json_data=[json_data]

        if not isinstance(json_data,list):

            return []

        raw :list[str]=[]
        
        
        for data1 in json_data:
            
            if not isinstance(data1,dict):
                continue
            row = {k.lower():v for k,v in data1.items()}

            cn_raw = row.get("common_name" , "")
            nv_raw = row.get("name_value" , "")

            cn = str(cn_raw).strip() if cn_raw is not None else""
            nv = str(nv_raw).strip() if nv_raw is not None else""
            
            
            if cn:
                raw.append(cn)

            if nv:
                raw.extend([a for a in nv.splitlines()])
                
            
        return raw
            
    
    def discover(self)->list[str]:
        
        
        raw : list[str]=[]
        sf = self.from_subfinder()
            
        if sf:
            self._save_raw("subfinder",sf)
            raw.extend(sf)
            
        
        
        ma = self.from_amass()
        
        if ma:
            self._save_raw("amass",ma)
            raw.extend(ma)
            
        
        crt  = self.from_crt()
        
        if crt:
            self._save_raw("crt",crt)
            raw.extend(crt)
            
        
        
        data1 =[self._target_normalize_match(sd) for sd in raw]
        data2 = self._depu_([d1 for d1 in data1 if d1])
        
        return data2
    
    
    def __call__(self)->list[str]:
        sub_domains= self.discover()
        
        return sub_domains