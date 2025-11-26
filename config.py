import os
from dotenv import load_dotenv

app_address = os.getcwd()

env_address = os.path.join(app_address, ".env")

load_dotenv(env_address)

port = os.getenv("PORT")

shodan_api = os.getenv("SHODAN_APIKEY")