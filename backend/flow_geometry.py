"""Deterministic interactions of the four measured flow inputs, not new sensors.

Keep this importable module in the runtime: exported sklearn pipelines reference
it by name. No byte, service, state, label, or endpoint inference is performed.
"""
import numpy as np

GEOMETRY_VERSION = 'flow-geometry-v1'
GEOMETRY_NAMES = (
    'log_duration', 'log_originator_packets', 'log_responder_packets',
    'log_two_plus_total_packets', 'log_packet_balance', 'originator_share',
    'log_smoothed_originator_rate', 'log_smoothed_responder_rate',
    'log_smoothed_total_rate', 'zero_duration', 'no_responder_packets',
)


def derive_geometry(frame):
    """Return finite features, including for zero-duration/one-way flows.

    Rates use additive smoothing, e.g. log((1 + packets)/(1 + seconds));
    they are explicitly not measurements of packets per second. Log-domain
    addition and scaled division avoid overflow for finite input counts.
    """
    values = frame[['duration_seconds', 'originator_packets', 'responder_packets']].to_numpy(dtype=float)
    if not np.isfinite(values).all() or (values < 0).any():
        raise ValueError('Geometry requires finite nonnegative measurements')
    duration, originator, responder = values.T
    ld, lo, lr = np.log1p(values).T
    total = np.logaddexp(lo, lr)
    scale = np.maximum(np.maximum(originator, responder), 1)
    scaled_o, scaled_r = originator / scale, responder / scale
    share = np.divide(scaled_o, scaled_o + scaled_r, out=np.zeros_like(scaled_o), where=(scaled_o + scaled_r) != 0)
    return np.column_stack((ld, lo, lr, total, lo - lr, share,
                            lo - ld, lr - ld, total - ld,
                            duration == 0, responder == 0))
