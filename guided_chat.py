"""Session-only guided intake. Uploaded evidence never enters the BGL workflow."""
from memory_scan import broad_memory, memory_report, MEMORY, FAULT
import re
from hashlib import sha256

TOPICS = [
 (r"timed?\s*out|timeout|समय समाप्त|टाइम.?आउट|time lag|der lag", "socket connection timed out",r"timed?\s*out|timeout|ETIMEDOUT"),
 (r"reset by peer|connection reset|कनेक्शन रीसेट", "socket connection reset by peer",r"reset by peer|connection reset|ECONNRESET"),
 (r"prefix|control stream","failed to read message prefix on control stream",r"message prefix|control stream"),
 (r"tlb|memory translation|मेमोरी ट्रांसलेशन","kernel data TLB error interrupt",r"\btlb\b|memory translation"),
 (r"storage interrupt","data storage interrupt",r"storage interrupt"),
 (r"lustre|mount fail|माउंट","Lustre mount failed",r"mount.*fail|fail.*mount"),
 (r"kernel terminat|कर्नेल बंद","kernel terminated",r"kernel terminat"),
 (r"link has been severed","socket link has been severed",r"link has been severed"),
 (r"crash|band ho|बंद हो","application crash",r"crash|exception|stopped working|segfault"),
]
def scan_logs(frame):
    levels=["FATAL","SEVERE","ERROR"]
    errors=frame[frame.Level.isin(levels)]
    counts=frame.Level.value_counts()
    rows=[f"Historical BGL sample | {len(frame):,} logs scanned",
          f"{len(errors)} error-level records across {errors.EventId.nunique()} event types",
          " | ".join(f"{level} {counts.get(level,0)}" for level in levels+["WARNING"]),
          "Warnings excluded from the total. Counts are log entries, not distinct outages.",
          "Most frequent error events"]
    for event,count in errors.EventId.value_counts().head(5).items():
        sample=errors[errors.EventId==event]
        rows.append(f"{event} ({count})  {str(sample.EventTemplate.iloc[0])[:85]}")
    rows.append("Open Log Explorer for the full list, including warnings and corrected messages.")
    return "\n".join(rows)

def respond(msg,blob,state,investigate,frame=None):
    msg=msg.strip()[:800]
    key=sha256(blob).hexdigest() if blob is not None else "BGL"
    if not state or state["key"]!=key:
        state=dict(key=key,history=[],pending=None,context="")
    def say(reply):
        state["history"]=(state["history"]+[dict(role="user",content=msg),dict(role="assistant",content=reply)])[-16:]
        return "",state["history"],state
    if not msg: return "",state["history"],state
    hindi=bool(re.search("[ऀ-ॿ]",msg))
    hing=bool(re.search(r"\b(mera|meri|hai|nahi|kya|raha|haan|band|kar|rha|hota|nhi)\b",msg,re.I))
    state["lang"]=2 if hindi else 1 if hing else state.get("lang",0)
    def tr(*args):return args[state["lang"]]
    pending=state["pending"]
    state["pending"]=None
    scan=bool(re.fullmatch(r"(?:(?:please|now|can you|see now) )*(?:(?:find|show|list|scan|check|detect|identify|search|analyze|analyse)(?: me)?(?: for)? )?(?:all |the |any |system |server |log )*(?:errors?|failures?|issues?|problems?|alerts?|logs?|what went wrong|what happened|error summary)(?: in (?:the )?(?:system |server )?logs?)?(?: now)?[.!?]*", " ".join(msg.lower().split())))
    scan=scan or bool(re.fullmatch(r"(?:tell me |show |find |list )?(?:all )?logs? errors?[.!?]*",msg,re.I))
    memory=broad_memory(msg)
    if memory and blob is None:
        state.update(boot=False,thermal=False,context="")
        if frame is None:
            from retrieval import df_clean as frame
        return say(memory_report(frame))
    if scan:
        state.update(boot=False,thermal=False,context="")
        if blob is None:
            if frame is None:
                from retrieval import df_clean as frame
            return say(scan_logs(frame))
    if pending and msg.lower() in ("yes","haan","ha","हाँ","हां","run"):
        state["context"]=""
        return say(investigate(pending))
    if msg.lower() in ("no","nahi","नहीं"):
        state["context"]=""
        return say(tr("What error did you see?","Kya error dikha?","क्या त्रुटि दिखी?"))
    context=(state["context"]+" "+msg).strip()[-1000:]
    state["context"]=context
    topic=next((t for t in TOPICS if re.search(t[0],msg,re.I)),None)
    boot=r"boot|startup repair|kernel-power|failed to start|unexpected shutdown|power failure|no operating system"
    startup=bool(re.search(r"not starting|won.t start|not turning on|no power|not boot|start nahi|start nhi|nahi chal|boot fail|black screen",msg,re.I))
    if blob is None and not re.search(r"\bapp(?:lication)?\b",msg,re.I) and (startup or (state.get("boot") and not topic)):
        state["boot"]=True
        state["thermal"]=False
        if re.search(r"no power|no lights|no fan|no light",msg,re.I):
            return say("If there are no lights or fans, the PC may not have started far enough to record a log. Does the charging light come on? Check the power cable and outlet. I cannot inspect hardware directly.")
        if re.search(r"black screen|blank screen|no display",msg,re.I):
            return say("Do you see the manufacturer logo before the screen goes black? If you see an error code, type it here. If you have a saved startup log, attach it and send 'boot'.")
        if re.search(r"repair|windows logo|stuck|blue screen",msg,re.I):
            return say("What exact startup error or stop code appears? Attach a redacted startup log if available and send 'boot' to find matching lines.")
        return say("What happens when you press the power button? Reply with 'no lights', 'black screen', or 'stuck on Windows logo'. If only an app fails, tell me its name and error. I cannot scan your PC. You can attach a redacted startup log and send 'boot'.")
    state["boot"]=False
    if blob is not None:
        if not blob or len(blob)>1048576 or b"\0" in blob:
            return say("Use a non-empty UTF-8 text log up to 1 MiB.")
        try: lines=blob.decode("utf-8-sig").splitlines()
        except UnicodeError:return say("Please save the log as UTF-8.")
        words=[w for w in re.findall(r"[a-z0-9_]{4,}",msg.lower()) if w not in "show find what when logs please error".split()]
        pattern=boot if startup or re.search(r"boot|startup",msg,re.I) else r"thermal|over[ -]?heat|temperature|throttl" if re.search(r"thermal|over[ -]?heat|temperature",msg,re.I) else topic[2] if topic else "|".join(map(re.escape,words[:6])) or r"error|fatal|warn|fail|exception"
        if scan:
            from log_explorer import explore, MODES
            title,rows=explore(None,blob,MODES[3])
            return say(title+"\n"+"\n".join(f"{r[1]} | {r[2]} | {r[3]} lines | L{r[4]}  {r[5]}\n{r[6]}" for r in rows[:10])+"\nOpen Log Explorer and attach the file there for all groups.")
        if memory: pattern=MEMORY
        hits=[(i,l) for i,l in enumerate(lines,1) if re.search(pattern,l,re.I) and (not memory or re.search(FAULT,l,re.I))]
        title=tr("Uploaded file only. Matching lines","Sirf uploaded file. Matching lines","केवल अपलोड की गई फ़ाइल। मिलती पंक्तियाँ")
        return say(f"{title} = {len(hits)}\n"+"\n".join(f"L{i}  {l[:220]}" for i,l in hits[:5])+
                   tr("\nCause unconfirmed. Try a specific error code.","\nCause confirm nahi hai. Error code bhejo.","\nकारण की पुष्टि नहीं हुई। त्रुटि कोड भेजें।"))
    if re.search(r"over[ -]?heat|too hot|heating up|thermal thrott|high temperature|garam",msg,re.I):
        state["thermal"]=True
        return say("I can't read your PC's temperature. Does it get hot while idle or only under load? Share the CPU or GPU temperature if available, or attach a redacted thermal log. The historical BGL sample cannot diagnose this PC.")
    if state.get("thermal") and not topic:
        return say("Please attach a redacted temperature log and type thermal to search it. I can check recorded warnings, but cannot confirm overheating from symptoms alone. Select New chat for another issue.")
    state["thermal"]=False
    if topic and topic[1]!='application crash' and not re.search(r"time lag|der lag",msg,re.I):
        state["pending"]=topic[1]
        return say(tr("Search historical BGL logs for","BGL ke purane logs mein ye search karun","क्या पुराने BGL लॉग में यह खोजूँ")+f" “{topic[1]}”? "+tr("Reply yes or no.","Haan ya nahi likho.","हाँ या नहीं लिखें।"))
    if re.search(r"connect|network|socket|नेटवर्क|कनेक्शन|der lag|time lag",context,re.I):
        return say(tr("Does it say timed out, reset by peer or something else?","Timeout dikhta hai ya connection reset? Exact message bhejo.","टाइमआउट या कनेक्शन रीसेट? असली संदेश लिखें।"))
    if re.search(r"app|crash|band|बंद|ऐप|एप",context,re.I):
        return say(tr("Does the app close, freeze or lose connection? Paste the exact error or attach a log.","App band hoti hai, hang hoti hai ya connection toot raha hai? Error bhejo.","ऐप बंद होता है, अटकता है या कनेक्शन टूटता है? संदेश लिखें।"))
    if len(msg)>8 and not re.search(r"^(hi|hello|namaste)\b",msg,re.I):
        state["pending"]=msg
        return say(tr("Search the historical BGL sample for this exact question? Reply yes. Otherwise describe the error.","BGL sample mein yahi sawaal khojun? Haan likho ya error batao.","क्या BGL में यही सवाल खोजूँ? हाँ लिखें या त्रुटि बताएं।"))
    return say(tr("What stopped working? What message appeared?","Kya kaam nahi kar raha? Kya message aaya?","क्या काम नहीं कर रहा? क्या संदेश आया?"))

def mount_chat(gr,gate,run,lock,frame=None):
    def investigate(query):
        with lock:
            if not gate(query)["supported"]:return "BGL sample • Insufficient evidence. Try an exact log message."
            result=run(query)
            return "Historical BGL sample only • "+query+"\n"+(result.get("corrected_report") or result.get("verified_summary") or "Insufficient evidence.")
    with gr.Tab("Guided Chat"):
        gr.Markdown("Type **find errors** to scan the sample or an attached log immediately. For a specific symptom, confirm a BGL search with **yes**. Reports are in English and saved in BGL history. This does not scan your PC.")
        history=gr.Chatbot(type="messages",render_markdown=False,height=340,label="Investigation chat")
        state=gr.State(None)
        latest=gr.Textbox(label="Latest reply",interactive=False,lines=3,max_lines=8)
        msg=gr.Textbox(label="What happened?")
        with gr.Row():
            send=gr.Button("Send",variant="primary")
            clear=gr.Button("New chat")
        gr.Markdown("Optional • Attach a redacted UTF-8 file up to 1 MiB for line matching only. No Qwen or BGL search while attached. Gradio may cache uploads locally. Changing files resets chat.")
        file=gr.File(type="binary",file_types=[".txt",".log",".csv"],label="Local log")
        def chat(m,b,s):
            try:
                value,messages,session=respond(m,b,s,investigate,frame)
                return value,messages,session,messages[-1]["content"] if messages else ""
            except Exception:
                import traceback
                traceback.print_exc()
                return m,((s or {}).get("history",[])+[dict(role="assistant",content="The investigation failed. Check the server terminal and retry.")]),s,"Investigation failed. Check the server terminal and retry."
        gr.on(triggers=[send.click,msg.submit],fn=chat,inputs=[msg,file,state],outputs=[msg,history,state,latest],api_name=False,queue=False,show_progress="minimal")
        file.change(lambda:([],None,""),None,[history,state,latest],queue=False)
        clear.click(lambda:("",[],None,None,""),None,[msg,history,state,file,latest],queue=False)
