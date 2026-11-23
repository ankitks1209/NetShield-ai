"""Compare a fixed candidate roster using official TRAINING data only.

Selection and threshold calibration have separate exact-feature groups. The
previously inspected official test file is a regression benchmark, not a new
blind test. This script never enables live verdicts.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sys
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder
from threadpoolctl import threadpool_limits

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
import flow_geometry
from flow_features import FEATURES, NUMERIC_FEATURES, TRANSPORTS, FEATURE_SCHEMA_VERSION
from train_flow_candidate import (GATES, PARAMETERS, feature_groups, offline_gate,
                                  read_dataset, select_threshold, sha256, summarize)

SEED = 57
ROSTER = (
    {'name': 'random-forest-original', 'geometry': False, 'family': 'forest', 'parameters': PARAMETERS},
    {'name': 'random-forest-geometry', 'geometry': True, 'family': 'forest',
     'parameters': {**PARAMETERS, 'class_weight': None}},
    {'name': 'histogram-boosting-geometry', 'geometry': True, 'family': 'histogram',
     'parameters': {'max_iter': 160, 'max_leaf_nodes': 31, 'min_samples_leaf': 30,
                    'l2_regularization': 5, 'learning_rate': .1,
                    'early_stopping': False, 'random_state': SEED}},
)


def split_groups(features, labels):
    groups = feature_groups(features)
    # Reserve calibration before comparing any candidates. Exact inputs stay
    # together in all three partitions; labels and row IDs are not group keys.
    pool, calibration = next(GroupShuffleSplit(n_splits=1, test_size=.2, random_state=SEED).split(features, labels, groups))
    fit_local, selection_local = next(GroupShuffleSplit(n_splits=1, test_size=.25, random_state=SEED + 1).split(features.iloc[pool], labels.iloc[pool], groups[pool]))
    fit, selection = pool[fit_local], pool[selection_local]
    partitions = [set(groups[index]) for index in (fit, selection, calibration)]
    if any(partitions[i] & partitions[j] for i in range(3) for j in range(i)):
        raise AssertionError('Feature group leakage')
    if set(labels.iloc[fit]) != set(labels): raise ValueError('Fit partition lost a target class')
    for name, indices in [('fit', fit), ('selection', selection), ('calibration', calibration)]:
        if set(labels.iloc[indices] != 'Normal') != {False, True}:
            raise ValueError(f'{name} partition requires normal and attack examples')
    return fit, selection, calibration


def build_pipeline(spec):
    numeric = FunctionTransformer(flow_geometry.derive_geometry if spec['geometry'] else np.log1p)
    features = ColumnTransformer([
        ('numeric', numeric, NUMERIC_FEATURES),
        ('transport', OneHotEncoder(categories=[list(TRANSPORTS)], handle_unknown='error', sparse_output=False), ['transport']),
    ], remainder='drop')
    estimator = (RandomForestClassifier if spec['family'] == 'forest' else HistGradientBoostingClassifier)(**spec['parameters'])
    return Pipeline([('features', features), ('classifier', estimator)])


def choose_candidate(results):
    # Predeclared selection objective: binary recall under the same 1% FPR
    # budget. Stable roster order resolves exact ties; test metrics never enter.
    return max(range(len(results)), key=lambda i: (results[i]['selection_metrics']['binary']['attack_recall'],
                                                  -results[i]['selection_metrics']['binary']['false_positive_rate']))


def train(train_path, test_path, output):
    output, train_path, test_path = Path(output), Path(train_path), Path(test_path)
    if output.exists() and any(output.iterdir()): raise ValueError('Use a new/empty model output directory')
    if train_path.resolve() == test_path.resolve(): raise ValueError('Training and benchmark files must differ')
    train_hash = sha256(train_path)
    features, labels, training_info = read_dataset(train_path)
    fit, selection, calibration = split_groups(features, labels)
    results, pipelines = [], []
    started = time.perf_counter()
    with threadpool_limits(limits=2):
        for spec in ROSTER:
            tick = time.perf_counter()
            pipeline = build_pipeline(spec).fit(features.iloc[fit], labels.iloc[fit])
            probabilities = pipeline.predict_proba(features.iloc[selection])
            threshold, _ = select_threshold(labels.iloc[selection], probabilities, pipeline.classes_, GATES['max_false_positive_rate'])
            metrics = summarize(labels.iloc[selection], probabilities, pipeline.classes_, threshold)
            results.append({**spec, 'selection_threshold': threshold, 'selection_metrics': metrics,
                            'fit_and_selection_seconds': round(time.perf_counter() - tick, 3)})
            pipelines.append(pipeline)
            print(json.dumps({'candidate': spec['name'], 'selection': metrics['binary']}), flush=True)
        winner = choose_candidate(results)
        pipeline, chosen = pipelines[winner], results[winner]
        classes = pipeline.classes_
        # Frozen winning pipeline: calibrate its operating threshold on a
        # separate training-only partition. Do not refit after calibration.
        probabilities = pipeline.predict_proba(features.iloc[calibration])
        threshold, selection_info = select_threshold(labels.iloc[calibration], probabilities, classes, GATES['max_false_positive_rate'])
        calibration_metrics = summarize(labels.iloc[calibration], probabilities, classes, threshold)
        test_hash = sha256(test_path)
        if test_hash == train_hash: raise ValueError('Training and benchmark contents must differ')
        benchmark_features, benchmark_labels, benchmark_info = read_dataset(test_path)
        probabilities = pipeline.predict_proba(benchmark_features)
        metrics = summarize(benchmark_labels, probabilities, classes, threshold)
        novel = ~np.isin(feature_groups(benchmark_features), feature_groups(features))
        novel_metrics = summarize(benchmark_labels.loc[novel], probabilities[novel], classes, threshold) if novel.any() else None
        # Compare the original-roster baseline on the SAME split, independently
        # calibrated with the same rule. This comparison cannot select a winner.
        baseline = pipelines[0]
        baseline_threshold, _ = select_threshold(labels.iloc[calibration], baseline.predict_proba(features.iloc[calibration]), baseline.classes_, GATES['max_false_positive_rate'])
        baseline_metrics = summarize(benchmark_labels, baseline.predict_proba(benchmark_features), baseline.classes_, baseline_threshold)
        timings = []
        for i in range(min(50, len(benchmark_features))):
            tick = time.perf_counter(); pipeline.predict_proba(benchmark_features.iloc[[i]])
            timings.append((time.perf_counter() - tick) * 1000)
    failures = offline_gate(metrics, novel_metrics)
    preprocessing = {'name': flow_geometry.GEOMETRY_VERSION, 'code_sha256': sha256(Path(flow_geometry.__file__)),
                     'derived_features_used': chosen['geometry']}
    manifest = {
        'schema_version': FEATURE_SCHEMA_VERSION, 'features': FEATURES, 'preprocessing': preprocessing,
        'target': 'attack_cat', 'seed': SEED, 'candidate_roster': list(ROSTER), 'selected_candidate': chosen['name'],
        'datasets': {'training_sha256': train_hash, 'testing_sha256': test_hash},
        'training_code_sha256': sha256(Path(__file__)),
        'training_helpers_code_sha256': sha256(Path(__file__).with_name('train_flow_candidate.py')),
        'feature_contract_code_sha256': sha256(Path(__file__).resolve().parents[1] / 'backend/flow_features.py'),
        'runtime': {'python': platform.python_version(), 'sklearn': sklearn.__version__, 'numpy': np.__version__, 'pandas': pd.__version__, 'joblib': joblib.__version__},
    }
    version = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()[:16]
    report = {
        **manifest, 'model_version': version, 'trained_at': datetime.now(timezone.utc).isoformat(),
        'training': training_info, 'official_holdout': benchmark_info,
        'split': {'method': 'Three disjoint exact-four-feature GroupShuffleSplit partitions of official training only',
                  'calibration_group_fraction': .2, 'selection_fraction_of_remaining_groups': .25,
                  'calibration_seed': SEED, 'selection_seed': SEED + 1,
                  'fit_rows': len(fit), 'selection_rows': len(selection), 'calibration_rows': len(calibration),
                  'shared_internal_groups': 0, 'novel_holdout_rows': int(novel.sum()),
                  'holdout_rows_with_features_seen_in_official_training': int((~novel).sum())},
        'selection_rule': 'Maximum selection attack recall at <=1% empirical selection FPR; lower FPR breaks ties; then roster order',
        'candidate_comparison': results, 'threshold': threshold,
        'threshold_selection': {'source': 'Separate training-only grouped calibration, after model selection', **selection_info},
        'calibration_metrics': calibration_metrics, 'holdout_metrics': metrics, 'novel_holdout_metrics': novel_metrics,
        'same_split_original_baseline': {'threshold': baseline_threshold, 'holdout_metrics': baseline_metrics},
        'declared_offline_gates': GATES, 'offline_gate_passed': not failures, 'offline_gate_failures': failures,
        'live_approved': False,
        'live_approval_reason': 'No independent labeled Zeek validation or cross-extractor equivalence evidence',
        'timing': {'train_and_evaluate_seconds': round(time.perf_counter() - started, 3),
                   'single_flow_pipeline_ms_p50': float(np.percentile(timings, 50)),
                   'single_flow_pipeline_ms_p95': float(np.percentile(timings, 95)), 'samples': len(timings)},
        'limitations': [
            'Official test data was inspected in earlier experiments; this is a regression benchmark, not a fresh blind test.',
            'Derived ratios/interactions add no new measured information to the four-field contract.',
            'UNSW was built using Argus, Bro-IDS, and custom algorithms; modern Zeek flow boundaries, direction, and packet accounting are not proven equivalent.',
            'Exact-group separation does not exclude temporal/session correlations.',
            'Empirical 1% calibration FPR is not a statistical or deployment guarantee.',
            'Class scores are uncalibrated; unlabeled live observations cannot measure precision/recall.',
        ],
    }
    output.mkdir(parents=True, exist_ok=True)
    bundle = {key: report[key] for key in ('schema_version', 'features', 'preprocessing', 'model_version', 'threshold', 'runtime')}
    bundle['pipeline'] = pipeline
    joblib.dump(bundle, output / 'model.joblib', compress=3)
    report['artifact_sha256'] = sha256(output / 'model.joblib')
    (output / 'evaluation.json').write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    print(json.dumps({'selected': chosen['name'], 'benchmark': metrics['binary'],
                      'same_split_baseline': baseline_metrics['binary'], 'offline_gate_failures': failures}, indent=2), flush=True)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    raw = Path(__file__).resolve().parent / 'data/raw/UNSW-NB15/Training and Testing Sets'
    parser.add_argument('--train', type=Path, default=raw / 'UNSW_NB15_training-set.csv')
    parser.add_argument('--test', type=Path, default=raw / 'UNSW_NB15_testing-set.csv')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    train(args.train, args.test, args.output)
