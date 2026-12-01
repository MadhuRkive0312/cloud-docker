import time, urllib.request
while True:
    try: urllib.request.urlopen("http://web:8080", timeout=3)
    except Exception: pass
    time.sleep(10)