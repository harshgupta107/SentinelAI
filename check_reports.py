import csv, time, statistics
from collections import defaultdict
from test_reports import ast, Path, re, validate_technical_analysis
from evidence import evaluate_timestamps
groups=defaultdict(list)
with open("data/BGL.csv",encoding="utf8") as f:
    for r in csv.DictReader(f):
        groups[r["EventId"]].append(dict(timestamp=int(r["Timestamp"]),line_id=int(r["LineId"]),node=r["Node"],severity=r["Level"],message=r["Content"]))
tree=ast.parse(Path("workflow.py").read_text(encoding="utf8"))
tree.body=[f for f in tree.body if isinstance(f,ast.FunctionDef) and f.name in ("grounded_report_agent","deterministic_report")]
def generate_response(*args,**kwargs):
    return "Truncated text with invalid time 9999999999"
exec(compile(tree,"workflow.py","exec"))
times=[]
for event,rows in groups.items():
    stamps=[r["timestamp"] for r in rows]
    nodes=sorted(set(r["node"] for r in rows))
    t=time.perf_counter()
    result=grounded_report_agent(dict(event_id=event,all_records=rows,first_timestamp=min(stamps),last_timestamp=max(stamps),
        affected_node_list=nodes,affected_known_nodes=len(nodes),unknown_node_records=0,error_message=rows[0]["message"],
        fatal_occurrences=sum(r["severity"]=="FATAL" for r in rows),total_occurrences=len(rows)))
    times.append((time.perf_counter()-t)*1000)
    report=result["report"]
    assert "rule-based" in report and "9999999999" not in report
    for r in rows:
        assert "| {line_id} | {timestamp} | {node} | {severity} |".format(**r) in report
print(len(groups),sum(map(len,groups.values())),statistics.median(times))
