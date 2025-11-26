from flask import Flask
from config import port

from app.api.scout import scout_bp

app = Flask(__name__) 
app.register_blueprint(scout_bp, url_prefix="/api/scout") 




if __name__ == "__main__":
   
   app.run(host="0.0.0.0",port=port,debug=True)