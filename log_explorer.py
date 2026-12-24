"""Read-only log explorer. Categories are hints, not confirmed causes."""
import re
from collections import defaultdict, Counter

RULES = [
 ("GPU memory", r"(cuda|gpu|hip).{0,45}out of memory|resourceexhaustederror|cuda_error_out_of_memory", "Compare GPU memory use with batch size and other running jobs."),
 ("GPU runtime", r"cudnn|cublas|cuda|nvidia|nccl|device.side assert", "Check the first GPU error, driver versions and worker logs."),
 ("Numerical stability", r"\bnan\b|non.?finite|gradient overflow|floatingpointError|loss.{0,10}inf\b", "Inspect the first invalid batch, input ranges and learning rate."),
 ("Data and tensors",r"shape mismatch|size mismatch|dimension out of range|cannot reshape|indexerror|shapes? cannot be multiplied|dataloader", "Compare input dimensions, labels and model expectations."),
 ("Cluster jobs",r"slurm|mpi_abort|mpi error|worker exited|time limit exceeded|distributed.*timeout","Compare scheduler limits and the first failing worker log."),
 ("Memory pressure",r"oomkill|out of memory|memoryerror|cannot allocate memory|heap space","Compare peak RAM and process or container limits."),
 ("Memory translation",r"\b[di]?tlb\b","Compare kernel traces on the affected node."),
 ("Memory hardware",r"\b(ddr|edram|ecc|dimm)\b|cache.*parity","Review correction counters by node. Summary messages can overlap."),
 ("Disk space",r"enospc|no space left|disk full|quota exceeded","Check free space, inodes and quotas."),
 ("Filesystem",r"lustre|\bnfs\b|mount|chdir|input/output error|filenotfound|no such file|read.only file","Check mount status, paths and file access."),
 ("Access",r"permission denied|access denied|unauthorized|authentication failed|forbidden|\bHTTP 40[13]\b","Review the affected account and required permissions."),
 ("Database",r"deadlock|sqlstate|postgres|mysql|sqlite|idoproxydb|connection pool|database","Check database status, lock waits and pool usage."),
 ("DNS",r"nxdomain|enotfound|name resolution|unknownhost|dns failure","Check hostname spelling and resolver logs."),
 ("Certificates",r"certificate|sslerror|tls handshake","Check certificate dates, hostname and system clock."),
 ("Web services",r"\bhttp.{0,12}[45]\d\d\b|bad gateway|service unavailable|too many requests","Compare the request time with upstream service logs."),
 ("Orders and payments",r"checkout|payment|order failed|transaction declined","Compare redacted transaction references across services."),
 ("Network",r"socket|connection|timed? ?out|etimedout|econn|packet|torus|network|link training|message prefix","Compare both endpoints and check for resets or timeouts."),
 ("Containers",r"crashloopbackoff|imagepullbackoff|errimagepull|kubelet|failedscheduling","Check pod events, image access and resource limits."),
 ("Boot and power",r"kernel.power|startup repair|boot fail|unexpected shutdown|thermal|overheat","Review boot logs and recorded temperatures."),
 ("Hardware",r"node ?card|machine check|hardware failure","Compare hardware health records across nodes."),
 ("Kernel and runtime",r"kernel|\brts\b|panic|storage interrupt|illegal instruction|segfault","Inspect nearby system messages and recent changes."),
 ("Application",r"traceback|exception|error loading|node map|assert|module not found|modulenotfound|importerror|crash","Read the first exception and check dependencies and paths.")
]
RULES=[(k,re.compile(p,re.I),h) for k,p,h in RULES]
HINTS={k:h for k,_,h in RULES}
HINTS["Other"]="Review adjacent lines and the service that produced this entry."
LEVELS=["FATAL","CRITICAL","SEVERE","ERROR","WARNING","INFO","DEBUG","TRACE","UNMARKED"]
MARK=re.compile(r"\b(FATAL|CRITICAL|SEVERE|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b",re.I)
SIGNAL=re.compile(r"errors?\b|fail(?:ed|ure|ures)?\b|exception|panic|timeout|timed out|denied|segfault|unavailable|refused|out of memory|oomkill|no space left|mismatch|traceback|crash|backoff|nxdomain|\bnan\b|\bhttp.{0,12}[45]\d\d\b|deadlock|overheat|illegal instruction|no such file|\beconn|enospc|non.?finite|reset by peer|severed|throttling",re.I)
COLUMNS=["Event / group","Category","Level","Records","First line ID","Example","Suggested check"]
MODES=["All records","Error levels","Warnings","Possible issues incl. INFO"]
def category(line):
    return next((k for k,p,_ in RULES if p.search(line)),"Other")

def records(frame,blob):
    if blob is None:
        for r in frame.itertuples():
            yield r.EventId,r.Level,str(r.LineId),r.Content,str(r.Node)
        return
    if not blob or len(blob)>1048576 or b"\0" in blob:
        raise ValueError("Choose a non-empty UTF-8 text file up to 1 MiB.")
    lines=blob.decode("utf-8-sig").splitlines()
    if len(lines)>25000 or any(len(s)>8192 for s in lines):
        raise ValueError("Split the file into at most 25,000 lines of up to 8,192 characters each.")
    for i,line in enumerate(lines,1):
        if not line.strip():continue
        m=MARK.search(line)
        level=m.group().upper() if m else "UNMARKED"
        yield "Upload","WARNING" if level=="WARN" else level,str(i),line,""

def explore(frame,blob=None,mode="All records",area="All",term=""):
    source="Uploaded file only" if blob is not None else "Historical BGL sample"
    term=term.strip().casefold()[:160]
    counts=Counter()
    examples={}
    scanned=0
    try:
        for event,level,num,msg,node in records(frame,blob):
            scanned+=1
            if mode==MODES[1] and level not in LEVELS[:4]:continue
            if mode==MODES[2] and level!="WARNING":continue
            if mode==MODES[3] and level not in LEVELS[:5] and not SIGNAL.search(msg):continue
            cat=category(msg)
            if area!="All" and area!=cat:continue
            if term and term not in (event+" "+msg+" "+cat+" "+node).casefold():continue
            if re.fullmatch(r"e\d+",term) and blob is None and term!=event.casefold():continue
            key=(event,cat,level)
            counts[key]+=1
            examples.setdefault(key,(num,msg[:200]))
    except UnicodeError:
        return "Upload must use UTF-8 encoding.",[]
    except ValueError as exc:
        return str(exc),[]
    rows=[[e,c,l,n,*examples[e,c,l],HINTS[c]] for (e,c,l),n in counts.most_common()]
    types=len(set(k[0] for k in counts))
    label=f"{types} event types" if blob is None else f"{len(rows)} category and level groups"
    return f"{source} | {scanned:,} records scanned | {sum(counts.values()):,} matched | {label}",rows

def mount_explorer(gr,frame):
    with gr.Tab("Log Explorer"):
        gr.Markdown("### Browse all events or check your own log\nThe counters above describe BGL only. Attach a redacted UTF-8 log to replace BGL here. Uploads are temporary local files and may be cached. Each nonblank line counts once. CSV and JSONL are searched as text.")
        source=gr.File(label="Optional log · up to 1 MiB",type="binary",file_types=[".log",".txt",".csv",".jsonl"])
        with gr.Row():
            mode=gr.Dropdown(MODES,value=MODES[0],label="Scope")
            area=gr.Dropdown(["All",*HINTS],value="All",label="Category")
            term=gr.Textbox(label="Filter",placeholder="E55, timeout, CUDA or a node name")
        go=gr.Button("Scan logs",variant="primary")
        summary,rows=explore(frame)
        status=gr.Textbox(value=summary,interactive=False,label="Results")
        gr.Markdown("Rows group records by event, category and level. Uploaded lines use the first explicit severity word. Possible issues also uses keywords. Categories and checks are suggestions. A log entry may describe a corrected problem or a diagnostic detail.")
        table=gr.Dataframe(headers=COLUMNS,value=rows,interactive=False,datatype=["str","str","str","number","str","str","str"],wrap=True)
        def update(b,m,a,t):return explore(frame,b,m,a,t)
        gr.on(triggers=[go.click,source.change,mode.change,area.change,term.submit],fn=update,inputs=[source,mode,area,term],outputs=[status,table],api_name=False,trigger_mode="always_last")
