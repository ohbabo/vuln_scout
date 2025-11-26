from flask import Blueprint,request,jsonify
from app.service.collector import domain_collect
from app.service.recon.dns_collector import dns_ip

scout_bp = Blueprint("scout",__name__)

@scout_bp.route("/ips",methods=["GET"]) #서브도메인 생성
def scout():


    t_domain = request.args.get("t_domain")
    
    if t_domain:
        t_domain = str(t_domain)

    if not t_domain:
        return jsonify({"error":"target domain is not required"})

    
    collector = domain_collect(t_domain)
    data = collector.collect_load() #data 구조
    """
    # 예상되는 data 구조 (collector.collect_load() 반환값)
    # {
    #     "target_domain": "example.com",
    #     "save_at": "2023-10-27 10:00:00",
    #     "ttl": 86400,
    #     "expired_at": "2023-10-28 10:00:00",
    #     "count": 5,
    #     "urls": [
    #         "http://example.com",
    #         "https://example.com/login",
    #         ...
    #     ]
    # }
    """
    urls = [u.get("url") for u in data.get("urls") if isinstance(u, dict) and u.get("url")]

    #ip변환 및 db 저장
    ips = dns_ip(urls,t_domain)()

    return jsonify({"t_domain":t_domain,"ips":ips,"count":len(ips)})


    

    
    