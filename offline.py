"""Start a loopback-only server with third-party network access disabled."""
import os, sys, ipaddress
os.environ.update(HF_HUB_OFFLINE="1",HF_HUB_DISABLE_TELEMETRY="1",GRADIO_ANALYTICS_ENABLED="False",DO_NOT_TRACK="1",NO_PROXY="localhost,127.0.0.1",USE_TF="0")
def local_only(event,args):
    if event in ("socket.connect","socket.sendto","socket.getaddrinfo"):
        host=args[0] if event=="socket.getaddrinfo" else args[1][0]
        if host in ("localhost","127.0.0.1","::1",None): return
        raise PermissionError("Offline mode")
sys.addaudithook(local_only)
import uvicorn
uvicorn.run("api:app",host="127.0.0.1",port=8000)
