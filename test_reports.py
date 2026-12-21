import ast
import re
import unittest
from pathlib import Path
from evidence import validate_technical_analysis

class ReportTests(unittest.TestCase):
    def generate(self, draft):
        # Isolate the actual report functions from GPU and database startup.
        tree = ast.parse(Path("workflow.py").read_text(encoding="utf8"))
        tree.body = [f for f in tree.body if isinstance(f, ast.FunctionDef)
                     and f.name in ("grounded_report_agent", "deterministic_report")]
        ns = dict(re=re, validate_technical_analysis=validate_technical_analysis,
                  generate_response=lambda *a, **kw: draft)
        exec(compile(tree,"workflow.py","exec"),ns)
        return ns["grounded_report_agent"](dict(event_id="E55",error_message="data TLB error interrupt",
            all_records=[],first_timestamp=100,last_timestamp=100,total_occurrences=1,
            fatal_occurrences=1,affected_known_nodes=1,unknown_node_records=0,affected_node_list=["demo"]))

    def test_invalid(self):
        result=self.generate("## Technical Explanation\nInvented timestamp 1132600084")
        self.assertIn("rule-based",result["report"])
        self.assertNotIn("1132600084",result["report"])
        self.assertFalse(result["validation"]["passed"])

    def test_valid(self):
        result=self.generate("\n".join("## "+s+"\nReview the kernel logs for further evidence."
            for s in ["Technical Explanation","Possible Causes","Recommended Diagnostic Actions","Additional Evidence Required"]))
        self.assertTrue(result["validation"]["passed"])
