"""Selection isolation, edge-case geometry, and export/runtime parity."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend'))
sys.path.insert(0, str(ROOT / 'ml'))
import flow_geometry
from flow_candidate import FlowCandidate
from flow_features import FEATURES, from_unsw, from_zeek
import improve_flow_candidate as trainer


class GeometryTests(unittest.TestCase):
    def test_zero_duration_one_way_and_large_counts_are_finite(self):
        frame = pd.DataFrame([[0, 0, 0, 'tcp'], [0, 2, 0, 'udp'],
                              [1e308, 1e308, 1e308, 'icmp']], columns=FEATURES)
        with np.errstate(over='raise', invalid='raise', divide='raise'):
            result = flow_geometry.derive_geometry(frame)
        self.assertEqual(result.shape, (3, len(flow_geometry.GEOMETRY_NAMES)))
        self.assertTrue(np.isfinite(result).all())
        self.assertEqual(result[0, -2:].tolist(), [1, 1])
        self.assertEqual(result[1, 5], 1)
        self.assertEqual(result[2, 5], .5)

    def test_offline_and_live_adapters_share_the_fitted_transformation(self):
        unsw = from_unsw({'dur': .25, 'spkts': 1, 'dpkts': 1, 'proto': 'udp'})
        zeek = from_zeek({'Flow Duration': .25, 'Fwd Packets': 1, 'Bwd Packets': 1,
                          'Protocol': 'UDP', 'missed_bytes': 0, 'Fwd Bytes': 10000})
        pipeline = trainer.build_pipeline(trainer.ROSTER[1])
        numeric = pipeline.named_steps['features'].transformers[0][1]
        np.testing.assert_array_equal(numeric.transform(pd.DataFrame([unsw])),
                                      numeric.transform(pd.DataFrame([zeek])))


class SelectionTests(unittest.TestCase):
    def test_duplicate_inputs_stay_in_one_of_three_partitions(self):
        rows = [[i / 100, i + 1, i % 5, 'tcp'] for i in range(150)]
        features = pd.DataFrame(rows + rows, columns=FEATURES)
        labels = pd.Series(['Normal' if i % 2 else 'Exploits' for i in range(150)] * 2)
        partitions = trainer.split_groups(features, labels)
        groups = trainer.feature_groups(features)
        self.assertEqual(sorted(np.concatenate(partitions)), list(range(len(features))))
        sets = [set(groups[p]) for p in partitions]
        self.assertFalse(sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2])
        self.assertTrue(all(len(p) > 0 for p in partitions))

    def test_winner_ignores_any_benchmark_results(self):
        def metrics(recall, fpr): return {'binary': {'attack_recall': recall, 'false_positive_rate': fpr}}
        results = [{'selection_metrics': metrics(.2, .01), 'holdout_metrics': metrics(1, 0)},
                   {'selection_metrics': metrics(.3, .009), 'holdout_metrics': metrics(0, 1)},
                   {'selection_metrics': metrics(.3, .01), 'holdout_metrics': metrics(1, 0)}]
        self.assertEqual(trainer.choose_candidate(results), 1)

    def test_export_reloads_and_geometry_code_changes_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, offset in [('train', 1), ('test', 3)]:
                pd.DataFrame([{'dur': offset + i / 100, 'proto': 'tcp' if i % 2 else 'udp',
                               'spkts': i + 2, 'dpkts': i % 8,
                               'attack_cat': 'Exploits' if i % 2 else 'Normal', 'label': i % 2}
                              for i in range(150)]).to_csv(root / f'{name}.csv', index=False)
            spec = {**trainer.ROSTER[1], 'parameters': {**trainer.ROSTER[1]['parameters'], 'n_estimators': 3}}
            with patch.object(trainer, 'ROSTER', (spec,)):
                report = trainer.train(root / 'train.csv', root / 'test.csv', root / 'model')
            candidate = FlowCandidate(); candidate.load(root / 'model', 'shadow')
            self.assertTrue(candidate.status()['loaded'])
            flow = {'Flow Duration': 3.01, 'Fwd Packets': 3, 'Bwd Packets': 1,
                    'Protocol': 'TCP', 'missed_bytes': 0}
            scored = candidate.score(flow)
            pipeline = candidate.bundle['pipeline']
            probabilities = pipeline.predict_proba(pd.DataFrame([from_zeek(flow)], columns=FEATURES))[0]
            self.assertAlmostEqual(scored['attack_score'], 1 - probabilities[list(pipeline.classes_).index('Normal')])
            self.assertEqual(scored['status'], 'shadow')
            self.assertFalse(scored['live_approved'])
            report['preprocessing']['code_sha256'] = hashlib.sha256(b'different implementation').hexdigest()
            (root / 'model/evaluation.json').write_text(json.dumps(report))
            with patch('flow_candidate.joblib.load') as loader, self.assertLogs('flow_candidate', level='ERROR'):
                rejected = FlowCandidate(); rejected.load(root / 'model', 'shadow')
            loader.assert_not_called()
            self.assertFalse(rejected.status()['loaded'])
