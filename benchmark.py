import time, json
from retrieval import relevance_gate, hybrid_search
cases = [
("The kernel raised an interrupt on a data TLB lookup", "E55"),
("CioStream could not read the prefix from its control stream", "E33"),
("Which socket read ended when the peer reset our connection?", "E30"),
("CioStream timed out awaiting the prefix", "E31"),
("A severed link interrupted a CioStream prefix read", "E29 E32"),
("Cannot mount Lustre at the specified path", "E80 E81"),
("Why did RTS stop executing after a panic?", "E108"),
("Received the wrong type of packet from the tree network", "E60"),
("Login chdir returned an input/output error", "E36"),
("Login chdir reports no such file or directory", "E37"),
("A shopping cart reset after coupon redemption", ""),
("Why did a spreadsheet lose its pivot table?", ""),
("My phone did not receive the sign-in code", ""),
("Cannot mount a phone case on a bicycle", ""),
("Why did my flight booking time out during payment?", ""),
("Browser cache failed to refresh the product catalog", "")]
relevance_gate("warm up")
rows=[]
for q,expected in cases:
    start=time.perf_counter()
    r=relevance_gate(q)
    actual=r["event_id"] if r["supported"] else ""
    rows.append(dict(question=q,expected=expected,actual=actual,
        correct=actual in expected.split() if expected else not actual,
        ms=round((time.perf_counter()-start)*1000,2)))
print(json.dumps(rows,indent=2))
