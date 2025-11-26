import sys
import requests
import re


SERVER_URL = "http://127.0.0.1:5000"



def main():

    print("vuln-scout cli tool")
    print("실행하겠습니까? y or Y \n 종료하시겠습니까? n or N \n 저장 DB 확인 하시겠습니까? db(미구현)")

    while True:

        play_cmd = str(input("입력: ")).lower()

        if play_cmd == "n":
            break

        elif play_cmd == "y" :
            print("WARNING: 타겟 도메인 공격대상을 제대로 확인하고 입력하세요.\n 법적인 책임은 당신에게 있습니다.\n")

            print("정찰할 타겟 도메인을 입력하세요")
            
            t_domain = str (input("target domain: ")).lower()

            url_re = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+?[a-z]{2,63}$",re.IGNORECASE)


            if not url_re.fullmatch(t_domain):
                print("유효하지 않은 도메인 형식입니다.\n")
                continue

            print("도메인 확인 되었습니다.\n")




            print("스캔중입니다.")
            try:
                res =requests.get(SERVER_URL+"/api/scout/ips",params={"t_domain":t_domain})

            except requests.exceptions.RequestException as e:
                print(f"연결실패. {e}")
                continue
       

            status = res.status_code

            if status != 200:
                print(f"서버에러 code:{status}")
                break

            
            if res.json() is None:
                print("데이터가 없음")
                continue

            data = res.json()

            print(f"t_domain {data.get('t_domain')} \n")
            print(f"count {data.get('count')} \n")
            print(f"ips {data.get('ips')} \n")

            
            

                           
            



            
            
        
       
        


if __name__ == "__main__":
    main()
