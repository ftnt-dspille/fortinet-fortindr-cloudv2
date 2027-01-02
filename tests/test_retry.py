"""A busy (429) or briefly unavailable (502 to 504) server: which calls are sent again, and after how long."""
import pytest
from conftest import OPS, FakeResponse

MODULE = OPS


@pytest.fixture
def slept(monkeypatch):
    waits = []
    monkeypatch.setattr(OPS.time, 'sleep', waits.append)
    return waits


class Answer:
    def __init__(self, status, **headers):
        self.status_code, self.headers = status, {k.replace('_', '-'): v for k, v in headers.items()}


@pytest.mark.parametrize('answers, safe, status, waits', [
    ([429, 429, 200], False, 200, [2, 4]),   # the server did nothing: any call is sent again
    ([429, 429, 429, 200], True, 429, [2, 4]),  # three tries in all
    ([503, 200], True, 200, [2]),
    ([503, 200], False, 503, []),            # it may have been carried out
    ([500, 200], True, 500, []),
    ([404, 200], True, 404, []),
])
def test_which_answers_are_tried_again(slept, answers, safe, status, waits):
    left = [Answer(s) for s in answers]
    assert MODULE.send_with_retry(lambda: left.pop(0), safe).status_code == status
    assert slept == waits


def test_retry_after_is_kept_and_a_long_one_is_not_waited_for(slept):
    left = [Answer(429, Retry_After='7'), Answer(200)]
    assert MODULE.send_with_retry(lambda: left.pop(0), False).status_code == 200
    left = [Answer(429, Retry_After='3600'), Answer(200)]
    assert MODULE.send_with_retry(lambda: left.pop(0), False).status_code == 429
    assert slept == [7]


@pytest.mark.parametrize('operation, params, tries', [
    ('get_detections', {}, 2), ('bulk_read_investigations', {'investigation_uuids': ['i-1']}, 2),
    ('create_rule', {'name': 'x'}, 1)])
def test_reads_are_repeated_after_a_503_and_writes_are_not(http, config, slept, operation, params, tries):
    http.route(None, '', lambda *_: FakeResponse(503 if len(http.calls) == 1 else 200, {}))
    if tries == 1:
        with pytest.raises(OPS.ConnectorError):
            getattr(OPS, operation)(config, params)
    else:
        getattr(OPS, operation)(config, params)
    assert len(http.calls) == tries
