from flask import Flask,request,jsonify
from app.service.collector import domain_collect    
from app.service.recon.dns_collector import dns_ip
from app.api.scout import scout_bp






app = Flask(__name__)

app.register_blueprint(scout_bp,url_prefix="/api/scout") #서브도메인 생성

if __name__ == "__main__":
    app.run(debug=True)
