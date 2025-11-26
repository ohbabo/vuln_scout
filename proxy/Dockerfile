#Base Image선택

FROM python:3.13-slim

WORKDIR /proxy


COPY requirements.txt . 
# .현재 / 컨테이너 내부의 proxy 디렉토리에 저장

RUN pip install --no-cashe-dir requirements.txt

COPY addon.py .
# . porxy안에 잇지만 컨테이너 내부에 저장

#expose 노출하다 포트 지정할때 사용
EXPOSE 8080

#CMD[""] 리스트 형식
#-s 스크립트 ,-p 

#mitmporxy 실행방법 3가지 mitmproxy 터미널,Ui, /// mitmdump 로그출력 // mitmwenb 웹브라우저 ui
#mitm 서버를 뛰은다.

#스크립트 py 파일을 불러온다
#포트를 정의한다. 
CMD [ "mitmproxy","-s","addon.py","-p","8080" ]



