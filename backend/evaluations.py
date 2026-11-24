"""Read aggregate CSV benchmark reports without loading serialized models."""
import json
import math
from pathlib import Path

REPORTS = {'cicids2017': 'cicids-full-v1', 'unsw-nb15': 'unsw-full-v1'}


def read_evaluation(directory, dataset):
    if dataset not in REPORTS:
        raise ValueError('Select a CICIDS2017 or UNSW-NB15 CSV benchmark')
    report = json.loads((Path(directory) / REPORTS[dataset] / 'evaluation.json').read_text())
    if not isinstance(report, dict): raise ValueError('Invalid benchmark report')
    if report['dataset'] != dataset or report['live_approved'] is not False:
        raise ValueError('Invalid benchmark provenance')
    metrics = report['argmax_metrics']
    classes = metrics['classification_report']
    if not isinstance(classes, dict): raise ValueError('Invalid classification report')
    def percent(value):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
            raise ValueError('Invalid benchmark score')
        return round(value * 100, 2)
    return {
        'dataset': dataset, 'model_name': 'Random Forest CSV benchmark',
        'model_version': report['model_version'], 'trained_at': report['trained_at'],
        'accuracy': percent(metrics['accuracy']),
        'precision': percent(classes['macro avg']['precision']), 'recall': percent(classes['macro avg']['recall']),
        'classes': {name: {'precision': percent(row['precision']), 'recall': percent(row['recall']),
                           'f1_score': percent(row['f1-score']), 'support': row['support']}
                    for name, row in classes.items() if isinstance(row, dict) and name not in {'macro avg', 'weighted avg', 'micro avg'}},
        'scope': report['split_method'], 'rows': report['holdout']['rows'],
        'decision_rule': 'Multiclass argmax; precision and recall are macro averages',
        'deployment': report['deployment'], 'live_approved': False,
        'limitations': report['limitations'],
    }
