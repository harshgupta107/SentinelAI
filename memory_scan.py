"""Read-only multi-event report for the historical BGL sample."""
import re

def broad_memory(question):
    q=" ".join(question.lower().split()).strip(" .?!")
    return bool(re.fullmatch(r"(?:(?:please|find|show|me|all|recurring|the|investigate|check|for|any|system|server|scan|list|analyze|analyse|what|are|there|detect) )*(?:memory|ram)(?:[- ]related)?(?: (?:errors?|issues?|failures?|problems?|faults?))?(?: in (?:the )?(?:logs|system|server))?",q))

MEMORY=r"\b(?:ddr|edram|tlb|dtlb|itlb|memory|ram|cache|ecc|dimm)\b"
FAULT=r"\b(?:errors?|failures?|faults?|parity|uncorrectable)\b"

def memory_report(frame):
    text=frame.Content.fillna("")
    rows=frame[text.str.contains(MEMORY,case=False)&text.str.contains(FAULT,case=False)]
    groups=rows.groupby("EventId")
    def nodes(g):
        return g.Node.dropna().loc[lambda x:x!='Unknown'].nunique()
    def fatal(g):
        return int(g.Level.eq("FATAL").sum())
    out=["Historical BGL sample | Memory-related events",
         f"{len(rows)} matching log records across {groups.ngroups} event types. {fatal(rows)} marked FATAL.",
         "Matched explicit DDR, embedded RAM, cache and address translation errors. Counts refer to log rows."]
    for event,g in sorted(groups,key=lambda x:(-fatal(x[1]),-len(x[1]))):
        msg=g.Content.iloc[0].lower()
        label=("Address translation (TLB)" if "tlb" in msg else
               "L3 embedded RAM" if "edram" in msg else
               "DDR memory" if "ddr" in msg else
               "Instruction cache" if "instruction cache" in msg else
               "Data cache" if "data cache" in msg else "Memory")
        levels=", ".join(f"{k} {v}" for k,v in g.Level.value_counts().items())
        out.append(f"{event} | {label} | {len(g)} records | {levels} | Known nodes {nodes(g)}")
        counts=g.Content.str.extract(r"(?i)(\d+)\s+(?:L3\s+)?(?:ddr|edram)\s+errors?\(s\).*?detected and corrected",expand=False)
        if counts.notna().all():
            out.append(f"Reported corrected errors in {event} messages = {counts.astype(int).sum()}.")
    out.extend(["Correction summaries may overlap. Do not add them across event types.",
                "Root cause unconfirmed. Compare kernel traces around TLB errors. Check whether corrected DDR errors recur on the same node. Verify attempted cache corrections against later messages.",
                "For a focused investigation, try 'kernel data TLB error interrupt'."])
    return "\n\n".join(out)
