import unittest
from evidence import (operation_match,verify_recovery,execute_simulated_recovery,
    create_simulated_environment,validate_technical_analysis,evaluate_timestamps)

class Checks(unittest.TestCase):
    def test_directory(self):
        q="Application cannot change directory because the file is missing"
        self.assertFalse(operation_match(q,"Error loading program image"))
        self.assertTrue(operation_match(q,"LOGIN chdir(pwd) failed: No such file"))
        self.assertFalse(operation_match(q,"LOGIN chdir(x) failed: Input/output error"))

    def test_generated_digits(self):
        self.assertFalse(validate_technical_analysis("At 1132609304")["passed"])

    def test_timeline(self):
        f={"all_timestamps":[1117869872,1117869876,1118958902]}
        m=evaluate_timestamps("1117869872 1118958902 1132609304 1132600084",f)
        self.assertEqual(m["f1_score"],57.14)
        self.assertEqual(m["missing"],[1117869876])

    def test_simulation(self):
        plan={"node":"demo","event_id":"E33"}
        for decision,failure,expected in [
            ("REJECTED",False,"NOT_EXECUTED"),
            ("APPROVED",True,"ESCALATE"),
            ("APPROVED",False,"SIMULATED_RECOVERY_VERIFIED")]:
            env=create_simulated_environment(plan)
            new,status=execute_simulated_recovery(plan,decision,env,failure)
            self.assertEqual(verify_recovery(new,status),expected)
            self.assertFalse(env["connection_active"])
