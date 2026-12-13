"""Benchmark sintético 2.3: positivos P1/P2 vs negativos por design etc."""
import unittest

from helpers import fresh_home


class T23Benchmark(unittest.TestCase):
    def setUp(self):
        fresh_home()

    def test_benchmark_metrics_honest_synthetic(self):
        from osph.benchmark import render_benchmark, run_benchmark
        result = run_benchmark()
        m = result["metrics"]
        self.assertEqual(m["positives_total"], 4)
        self.assertEqual(m["positives_detected"], 4, result)
        self.assertEqual(m["positives_reproduced"], 4, result)
        self.assertEqual(m["negatives_total"], 7)
        self.assertEqual(m["negatives_discarded"], 7, result)
        self.assertEqual(m["false_positives"], 0, result)
        self.assertEqual(m["false_negatives"], 0, result)
        text = render_benchmark(result)
        self.assertIn("Não promete achar P1/P2", text)
        self.assertIn("não mede cobertura em projeto real", text)


if __name__ == "__main__":
    unittest.main()
