from fastapi import FastAPI
from pydantic import BaseModel, Field
import gradio as gr
from dashboard import dashboard, get_incident_history
from memory_scan import broad_memory, memory_report, MEMORY
from workflow import df_clean
from workflow import run_sentinel, relevance_gate, db_lock

app=FastAPI(title="SentinelAI")

class Query(BaseModel):
    question: str = Field(min_length=3,max_length=1200)

@app.get("/health")
def health():
    return {"status":"ready","mode":"simulation"}

@app.get("/incidents")
def history():
    return get_incident_history().to_dict("records")

@app.post("/investigate")
def investigate(body:Query):
    with db_lock:
        if broad_memory(body.question):
            report=memory_report(df_clean)
            return {"status":"SUMMARY","incident_id":None,"verified_summary":report,"corrected_report":report,"missing_tools":[]}
        gate=relevance_gate(body.question)
        if not gate["supported"]:
            return {"status":"INSUFFICIENT_EVIDENCE","gate":gate}
        result=run_sentinel(body.question)
        return {"gate":gate, **{k:result.get(k) for k in
            ("status","incident_id","verified_summary","corrected_report","missing_tools")}}

app=gr.mount_gradio_app(app,dashboard,path="/ui")
