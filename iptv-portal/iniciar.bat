@echo off
cd /d %~dp0
set SECRET_KEY=Yc-NTGDSOUbAVkaJdMuuGEAf__AquLZOm-NRwMz1ytd-Iozuk7TV7ZRMWTRENqYc
set TELEGRAM_TOKEN=9083049772:AAFEbKS6w_pBnTfhFVHIDsoJclmbe90qj8k
set TELEGRAM_CHAT_ID=8630842594
set HTTPS=1
py -m waitress --listen=127.0.0.1:8000 app:app