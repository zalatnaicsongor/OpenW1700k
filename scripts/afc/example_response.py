#!/usr/bin/env python3
"""Pure offline AFC decision-oracle fixtures, NOT an AFCD or radio controller.

The JSON member spellings are adapted from hostapd's pinned hwsim/test_afc.py;
fixed nonnumeric request ID and nonstandard test ruleset prevent a fixture from
being mistaken for an actual hostapd inquiry/response. No network, sockets,
GPS input, coordinates, subprocess, files, driver API, real grant or transmitter.
This oracle intentionally accepts only a small frequency-range fixture subset.
Its 'valid synthetic' verdict never authorizes emissions or outputs RF settings.
"""

import datetime as dt
import json
import math
from dataclasses import dataclass

UTC = dt.timezone.utc
NOW = dt.datetime(2000, 1, 1, 12, 0, tzinfo=UTC)  # fictional test clock
FIXTURE_ID = 'offline-example'
FIXTURE_RULESET = 'synthetic-only'
FIXTURE_VERSION = '1.4-offline-fixture'
FIXTURE_MARK = 'offline-only-not-a-grant'


@dataclass(frozen=True)
class Verdict:
    reason: str
    synthetic_metadata_valid: bool = False
    # An offline proof never grants authorization or emits driver power settings.
    may_transmit: bool = False


def deny(reason):
    return Verdict(reason)


def unique_members(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON member')
        obj[key] = value
    return obj


def reject_constant(value):
    raise ValueError('non-finite JSON constant')


def strict_zulu(value):
    if not isinstance(value, str):
        raise ValueError('missing or malformed expiration')
    date = dt.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)
    if date.strftime('%Y-%m-%dT%H:%M:%SZ') != value:
        raise ValueError('non-canonical expiration')
    return date


def integer(value):
    return type(value) is int


def finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def full_interval_coverage(ranges, low, high):
    """No inferred authorization from the center frequency alone."""
    if not isinstance(ranges, list) or not ranges or len(ranges) > 16:
        return False
    intervals = []
    for item in ranges:
        if not isinstance(item, dict) or set(item) != {'frequencyRange', 'maxPsd'}:
            return False
        f = item['frequencyRange']
        if not isinstance(f, dict) or set(f) != {'lowFrequency', 'highFrequency'}:
            return False
        lo, hi, psd = f['lowFrequency'], f['highFrequency'], item['maxPsd']
        if not integer(lo) or not integer(hi) or not (5925 <= lo < hi <= 6425):
            return False  # narrow test-only lower-band scope, not a general RF policy
        if not finite_number(psd) or not (-100 <= psd <= 1):
            return False  # deliberately low-power test envelope, no escalation
        intervals.append((lo, hi))
    edge = low
    for lo, hi in sorted(intervals):
        if hi <= edge:
            continue
        if lo > edge:
            return False
        edge = max(edge, hi)
        if edge >= high:
            return True
    return False


def evaluate_fixture(context, reply_text, when=NOW):
    """Pure local test oracle, not the actual hostapd parser or authorization.

    'context' is an invented in-memory test witness, not provider proof, GNSS
    measurement, legal authority, or trust material supplied by a live request.
    The real implementation must independently establish these facts.
    """
    if not isinstance(context, dict) or context.get('mark') != FIXTURE_MARK:
        return deny('NOT_A_FIXTURE')
    if context.get('region') == 'HU':
        return deny('NO_STANDARD_POWER_IN_FIXTURE')
    if context.get('region') != 'US-test':
        return deny('UNSUPPORTED_TEST_JURISDICTION')
    loc = context.get('location')
    if not isinstance(loc, dict) or loc.get('valid') is not True:
        return deny('NO_VALID_LOCATION')
    if loc.get('fresh') is not True:
        return deny('STALE_LOCATION')
    if loc.get('region') != context['region']:
        return deny('REGION_MISMATCH')
    if loc.get('id') != context.get('request_location_id'):
        return deny('LOCATION_CHANGED')
    if not finite_number(loc.get('uncertainty_m')) or loc['uncertainty_m'] <= 0:
        return deny('MISSING_LOCATION_UNCERTAINTY')
    if context.get('provider_witness') != 'synthetic-only':
        return deny('NO_SYNTHETIC_TRUST_WITNESS')
    if context.get('request_id') != FIXTURE_ID or context.get('ruleset') != FIXTURE_RULESET:
        return deny('NOT_A_FIXTURE')
    if not isinstance(reply_text, str) or len(reply_text) > 16384:
        return deny('MALFORMED_REPLY')
    try:
        reply = json.loads(reply_text, object_pairs_hook=unique_members,
                           parse_constant=reject_constant)
    except (ValueError, TypeError, RecursionError):
        return deny('MALFORMED_REPLY')
    if not isinstance(reply, dict) or reply.get('version') != FIXTURE_VERSION:
        return deny('VERSION_MISMATCH')
    items = reply.get('availableSpectrumInquiryResponses')
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        return deny('MISSING_OR_AMBIGUOUS_REPLY')
    item = items[0]
    if item.get('requestId') != FIXTURE_ID:
        return deny('REQUEST_MISMATCH')
    if item.get('rulesetId') != FIXTURE_RULESET:
        return deny('RULESET_MISMATCH')
    response = item.get('response')
    if not isinstance(response, dict) or not integer(response.get('responseCode')):
        return deny('MALFORMED_RESPONSE_CODE')
    if response['responseCode'] != 0:
        return deny('DENIED')  # positive/nonzero status can never be useful data
    try:
        expire = strict_zulu(item.get('availabilityExpireTime'))
    except (ValueError, TypeError, OverflowError):
        return deny('INVALID_EXPIRY')
    if expire <= when:
        return deny('EXPIRED')
    low, high = context.get('occupied_low_mhz'), context.get('occupied_high_mhz')
    if not integer(low) or not integer(high) or not 5945 <= low < high <= 6425:
        return deny('OUTSIDE_TEST_BAND')
    # Prototype covers only frequency-range response semantics from hwsim.
    # Channel-only/contradictory inputs are never promoted to successful here.
    if item.get('availableChannelInfo') not in (None, []):
        return deny('UNMODELED_CHANNEL_INFO')
    if not full_interval_coverage(item.get('availableFrequencyInfo'), low, high):
        return deny('NO_FULL_OCCUPIED_RANGE')
    return Verdict('VALID_SYNTHETIC_METADATA_ONLY', synthetic_metadata_valid=True)


def base_context():
    return {'mark': FIXTURE_MARK, 'region': 'US-test',
            'provider_witness': 'synthetic-only', 'request_id': FIXTURE_ID,
            'ruleset': FIXTURE_RULESET, 'request_location_id': 'invented-fix-A',
            'location': {'id': 'invented-fix-A', 'region': 'US-test', 'valid': True,
                         'fresh': True, 'uncertainty_m': 50},
            'occupied_low_mhz': 5965, 'occupied_high_mhz': 5985}


def range_item(lo, hi, psd=1):
    return {'frequencyRange': {'lowFrequency': lo, 'highFrequency': hi}, 'maxPsd': psd}


def base_reply():
    return {'version': FIXTURE_VERSION, 'availableSpectrumInquiryResponses': [{
        'requestId': FIXTURE_ID, 'rulesetId': FIXTURE_RULESET,
        'response': {'responseCode': 0},
        'availabilityExpireTime': '2000-01-01T13:00:00Z',
        'availableFrequencyInfo': [range_item(5965, 5985)], 'availableChannelInfo': []}]}


def item(reply):
    return reply['availableSpectrumInquiryResponses'][0]
