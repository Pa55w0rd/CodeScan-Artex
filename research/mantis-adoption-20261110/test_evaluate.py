import unittest
from evaluate import score


class EvaluationContract(unittest.TestCase):
    def setUp(self):
        self.answers = {"source_sha256": "fixture", "cases": [
            {"id": "c1", "vulnerable": True}, {"id": "c2", "vulnerable": True},
            {"id": "c3", "vulnerable": False}, {"id": "c4", "vulnerable": False},
        ]}
        self.observations = {"source_sha256": "fixture", "run_mode": "scoring_contract_test", "cases": [
            {"id": "c1", "verdict": "vulnerable", "review_evidence": "独立确认"},
            {"id": "c3", "verdict": "vulnerable", "review_evidence": "独立确认模型误报"},
        ], "usage": {"input_tokens": 100, "output_tokens": 20, "elapsed_ms": 60}}

    def test_unknown_does_not_inflate_negative_accuracy(self):
        r = score(self.answers, self.observations, "fixture")
        self.assertEqual((r["true_positive"], r["false_positive"], r["false_negative"], r["true_negative"]), (1, 1, 1, 0))
        self.assertEqual(r["precision"], .5)
        self.assertEqual(r["recall"], .5)
        self.assertEqual(r["negative_false_positive_rate"], 1)
        self.assertFalse(r["model_effectiveness_measured"])
        self.assertEqual(r["tokens_per_true_positive"], 120)

    def test_duplicate_cannot_boost_score(self):
        self.observations["cases"].append(self.observations["cases"][0])
        with self.assertRaises(ValueError):
            score(self.answers, self.observations, "fixture")

    def test_source_change_rejects_stale_result(self):
        with self.assertRaises(ValueError):
            score(self.answers, self.observations, "changed")

    def test_model_prose_without_review_is_not_a_verdict(self):
        del self.observations["cases"][0]["review_evidence"]
        with self.assertRaises(ValueError):
            score(self.answers, self.observations, "fixture")

    def test_real_run_requires_attribution(self):
        self.observations["run_mode"] = "model_audit"
        with self.assertRaises(ValueError):
            score(self.answers, self.observations, "fixture")

    def test_no_positive_prediction_is_undefined_precision(self):
        self.observations["cases"] = []
        r = score(self.answers, self.observations, "fixture")
        self.assertIsNone(r["precision"])
        self.assertEqual(r["recall"], 0)
        self.assertEqual(r["true_negative"], 0)
        self.assertIsNone(r["negative_false_positive_rate"])

    def test_empty_case_identifier_is_rejected(self):
        self.answers["cases"][0]["id"] = ""
        with self.assertRaises(ValueError):
            score(self.answers, self.observations, "fixture")


if __name__ == "__main__":
    unittest.main()
