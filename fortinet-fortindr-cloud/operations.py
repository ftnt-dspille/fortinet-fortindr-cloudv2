"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""

import requests, json, os
from django.conf import settings
from connectors.core.connector import ConnectorError, get_logger
from .constants import *

try:
    from connectors.cyops_utilities.builtins import upload_file_to_cyops
except:
    pass

logger = get_logger('fortinet-fortindr-cloud')


class FortiNDR(object):
    def __init__(self, config, *args, **kwargs):
        self.api_key = config.get('api_key')
        self.verify_ssl = config.get('verify_ssl')

    def make_rest_call(self, url, method='GET', data=None, params=None):
        try:
            headers = {
                'Authorization': 'IBToken ' + self.api_key,
                'Content-Type': 'application/json'
            }
            logger.debug("Endpoint {0}".format(url))
            response = requests.request(method, url, data=data, params=params,
                                        headers=headers,
                                        verify=self.verify_ssl)
            logger.debug("response_content {0}:{1}".format(response.status_code, response.content))
            if response.ok or response.status_code == 204:
                logger.info('Successfully got response for url {0}'.format(url))
                if 'json' in str(response.headers):
                    return response.json()
                else:
                    return dict()
            elif response.status_code == 404:
                return {"message": "Not Found"}
            elif response.status_code == 500:
                raise ConnectorError("Internal Server Error")
            else:
                raise ConnectorError("{0}".format(response.content))
        except requests.exceptions.SSLError:
            raise ConnectorError('SSL certificate validation failed')
        except requests.exceptions.ConnectTimeout:
            raise ConnectorError('The request timed out while trying to connect to the server')
        except requests.exceptions.ReadTimeout:
            raise ConnectorError(
                'The server did not send any data in the allotted amount of time')
        except requests.exceptions.ConnectionError:
            raise ConnectorError('Invalid Credentials')
        except Exception as err:
            raise ConnectorError(str(err))



def _lowered(value):
    """Lower-case a select/multiselect value however the playbook passed it.

    Accepts a string (also comma-separated), a list, or a nested list (what an
    ingestion multiselect setting produces). Returns a flat list of non-empty
    lower-case strings.
    """
    out = []
    stack = [value]
    while stack:
        item = stack.pop(0)
        if item is None:
            continue
        if isinstance(item, (list, tuple, set)):
            stack[0:0] = list(item)
        else:
            out.extend(part.strip().lower() for part in str(item).split(',') if part.strip())
    return out


def _lowered_one(value):
    """A single-value filter: one item -> that string; several -> the list; none -> ''."""
    values = _lowered(value)
    if not values:
        return ''
    return values[0] if len(values) == 1 else values


def build_payload(payload):
    payload = {k: v for k, v in payload.items() if v is not None and v != ''}
    return payload


def sensor_cloud_region(config):
    if config.get('cloud_region') == "US Region":
        cloud_region = US_Sensors
    else:
        cloud_region = EU_Sensors
    return cloud_region


def detection_cloud_region(config):
    if config.get('cloud_region') == "US Region":
        cloud_region = US_Detection
    else:
        cloud_region = EU_Detection
    return cloud_region


def annotation_cloud_region(config):
    if config.get('cloud_region') == "US Region":
        cloud_region = US_Annotation
    else:
        cloud_region = EU_Annotation
    return cloud_region


def annotation_bulk_cloud_region(config):
    if config.get('cloud_region') == "US Region":
        cloud_region = US_Annotation_Bulk
    else:
        cloud_region = EU_Annotation_Bulk
    return cloud_region


def entity_cloud_region(config):
    if config.get('cloud_region') == "US Region":
        cloud_region = US_Entity
    else:
        cloud_region = EU_Entity
    return cloud_region


def entity_tracking_cloud_region(config):
    if config.get('cloud_region') == "US Region":
        cloud_region = US_Entity_Tracking
    else:
        cloud_region = EU_Entity_Tracking
    return cloud_region


def get_pcap_tasks(config, params):
    ndr = FortiNDR(config)
    task_uuid = params.pop('task_uuid', '')
    cloud_region = sensor_cloud_region(config)
    if task_uuid:
        endpoint = cloud_region + 'pcaptasks/{0}'.format(task_uuid)
        params = {}
    else:
        endpoint = cloud_region + 'pcaptasks'
        params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def download_pcap_task_file(config, params):
    ndr = FortiNDR(config)
    task_uuid = params.pop('task_uuid')
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'pcaptasks/{0}/download/file'.format(task_uuid)
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    try:
        if response.get('message'):
            return response
    except:
        file_name = response[1]
        path = os.path.join(settings.TMP_FILE_ROOT, file_name)
        logger.error("Path: {0}".format(path))
        with open(path, 'wb') as fp:
            fp.write(response[0])
        attach_response = upload_file_to_cyops(file_path=file_name, filename=file_name,
                                               name=file_name, create_attachment=True)
        return attach_response


def terminate_pcap_task(config, params):
    ndr = FortiNDR(config)
    task_uuid = params.get('task_uuid')
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'pcaptasks/{0}/terminate'.format(task_uuid)
    response = ndr.make_rest_call(endpoint, method='PUT', params={})
    if response.get('message'):
        return response
    else:
        return {'message': 'Successfully terminated PCAP task {0}'.format(task_uuid)}


def delete_pcap_task(config, params):
    ndr = FortiNDR(config)
    task_uuid = params.get('task_uuid')
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'pcaptasks/{0}'.format(task_uuid)
    response = ndr.make_rest_call(endpoint, method='DELETE', params={})
    if response.get('message'):
        return response
    else:
        return {'message': 'Successfully deleted PCAP task {0}'.format(task_uuid)}


def get_sensors(config, params):
    ndr = FortiNDR(config)
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'sensors'
    include = params.get('include')
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params.update({'include': _lowered(include) or ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_devices_with_detection(config, params):
    ndr = FortiNDR(config)
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'devices'
    status = params.get('status')
    params.update(
        {'account_uuid': params.get('account_uuid') or config.get('account_uuid') or ''})
    params.update({'status': _lowered(status) or ''})
    params.update({'sort_by': SORT_BY.get(params.get('sort_by')) if params.get('sort_by') else ''})
    params.update({'sort_order': SORT_ORDER.get(params.get('sort_order')) if params.get('sort_order') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_telemetry_events(config, params):
    ndr = FortiNDR(config)
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'telemetry/events'
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params.update({'interval': _lowered_one(params.get('interval'))})
    params.update({'event_type': EVENT_TYPE.get(params.get('event_type')) if params.get('event_type') else ''})
    params.update({'group_by': GROUP_BY.get(params.get('group_by')) if params.get('group_by') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_telemetry_bandwidth(config, params):
    ndr = FortiNDR(config)
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'telemetry/network_usage'
    params.update({'interval': Interval.get(params.get('interval')) if params.get('interval') else ''})
    params.update({'sort_order': SORT_ORDER.get(params.get('sort_order')) if params.get('sort_order') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_telemetry_packetstats(config, params):
    ndr = FortiNDR(config)
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'telemetry/packetstats'
    params.update({'interval': _lowered_one(params.get('interval'))})
    params.update({'group_by': GROUP_BY.get(params.get('group_by')) if params.get('group_by') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_entity_tracking(config, params):
    ndr = FortiNDR(config)
    entity_type, entity_value = params.pop('entity_type'), params.pop('entity_value')
    cloud_region = entity_tracking_cloud_region(config)
    if entity_type == 'IP Address':
        endpoint = cloud_region + 'tracking/ip/{0}'.format(entity_value)
    elif entity_type == 'MAC Address':
        endpoint = cloud_region + 'tracking/mac/{0}'.format(entity_value)
    else:
        endpoint = cloud_region + 'tracking/hostname/{0}'.format(entity_value)
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_entity_summary(config, params):
    ndr = FortiNDR(config)
    cloud_region = entity_cloud_region(config)
    endpoint = cloud_region + '{0}/summary'.format(params.get('entity'))
    response = ndr.make_rest_call(endpoint, params={})
    return response


def get_entity_pdns(config, params):
    ndr = FortiNDR(config)
    cloud_region = entity_cloud_region(config)
    endpoint = cloud_region + '{0}/pdns'.format(params.pop('entity'))
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_detection_events(config, params):
    ndr = FortiNDR(config)
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'events'
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_detection_rule_indicators(config, params):
    ndr = FortiNDR(config)
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'indicators/rule_counts'
    detection_status = params.get('detection_status')
    params.update({'detection_status': _lowered(detection_status) or ['active']})
    params.update({'sort_order': SORT_ORDER.get(params.get('sort_order')) if params.get('sort_order') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_detections(config, params):
    ndr = FortiNDR(config)
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'detections'
    status, include = params.get('status'), params.get('include')
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params.update({'status': _lowered(status) or ['active']})
    params.update({'include': _lowered(include) or ''})
    params.update({'sort_by': SORT_BY.get(params.get('sort_by')) if params.get('sort_by') else ''})
    params.update({'sort_order': SORT_ORDER.get(params.get('sort_order')) if params.get('sort_order') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_detection_alerts(config, params):
    """One windowed, enriched pull for Data Ingestion.

    Calls get_detections once per window with the rules and indicators included,
    pages through the window, joins each detection to its OWN rule by rule_uuid
    (never rules[0]), and returns a flat list ready for a 1:1 alert mapping.
    """
    ndr = FortiNDR(config)
    endpoint = detection_cloud_region(config) + 'detections'
    max_results = int(params.get('max_results') or 0) or None
    page_size = int(params.get('page_size') or 1000)
    base = {
        'account_uuid': config.get('account_uuid') or params.get('account_uuid') or '',
        'status': _lowered(params.get('status')) or ['active'],
        'include': ['rules', 'indicators'],
        'created_start_date': params.get('created_start_date') or '',
        'created_end_date': params.get('created_end_date') or '',
        'sort_by': 'created',
        'sort_order': 'asc',
    }
    if params.get('rule_uuid'):
        base['rule_uuid'] = params.get('rule_uuid')
    if params.get('device_ip'):
        base['device_ip'] = params.get('device_ip')

    detections, rule_index, offset = [], {}, 0
    while True:
        page = dict(base, limit=page_size, offset=offset)
        resp = ndr.make_rest_call(endpoint, params=build_payload(page)) or {}
        for rule in (resp.get('rules') or []):
            if rule.get('uuid'):
                rule_index[rule['uuid']] = rule
        batch = resp.get('detections') or []
        detections.extend(batch)
        offset += len(batch)
        if len(batch) < page_size:
            break
        if max_results and len(detections) >= max_results:
            detections = detections[:max_results]
            break

    portal = (config.get('portal_url') or params.get('portal_url') or '').rstrip('/')
    alerts = [_enrich_detection(d, rule_index, portal) for d in detections]
    return {'alerts': alerts, 'count': len(alerts)}


def _enrich_detection(det, rule_index, portal):
    rule = rule_index.get(det.get('rule_uuid'), {}) or {}
    mitre = [a for a in (rule.get('primary_attack_id'), rule.get('secondary_attack_id')) if a]
    indicators = []
    for ind in (det.get('indicators') or []):
        field = ind.get('field') or ''
        for value in (ind.get('values') or []):
            if value is not None and str(value) != '':
                indicators.append({'type': field, 'value': value})
    return {
        'uuid': det.get('uuid'),
        'status': det.get('status'),
        'resolution': det.get('resolution'),
        'created': det.get('created'),
        'updated': det.get('updated'),
        'first_seen': det.get('first_seen'),
        'last_seen': det.get('last_seen'),
        'event_count': det.get('event_count'),
        'account_uuid': det.get('account_uuid'),
        'sensor_id': det.get('sensor_id'),
        'device_ip': det.get('device_ip'),
        'hostname': det.get('hostname'),
        'username': det.get('username'),
        'muted': det.get('muted'),
        'rule_uuid': det.get('rule_uuid'),
        'rule_name': rule.get('name'),
        'rule_category': rule.get('category'),
        'rule_severity': rule.get('severity'),
        'rule_confidence': rule.get('confidence'),
        'rule_description': rule.get('description'),
        'rule_signature': rule.get('query_signature'),
        'mitre_attack_ids': mitre,
        'indicators': indicators,
        'detection_url': (portal + '/detections/detection/' + det.get('uuid')) if (portal and det.get('uuid')) else '',
    }


def resolve_detection(config, params):
    ndr = FortiNDR(config)
    detection_uuid = params.pop('detection_uuid')
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'detections/{0}/resolve'.format(detection_uuid)
    params.update({'resolution': Resolution.get(params.get('resolution')) if params.get('resolution') else ''})
    payload = build_payload(params)
    response = ndr.make_rest_call(endpoint, method='PUT', data=json.dumps(payload))
    if response.get('message'):
        return response
    else:
        return {"message": "Successfully resolved detection {0}".format(detection_uuid)}


def get_detection_rules(config, params):
    ndr = FortiNDR(config)
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'rules'
    severity, confidence, category = params.get('severity'), params.get('confidence'), params.get('category')
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params.update({'sort_by': SORT_BY.get(params.get('sort_by')) if params.get('sort_by') else ''})
    params.update({'sort_order': SORT_ORDER.get(params.get('sort_order')) if params.get('sort_order') else ''})
    params.update({'severity': _lowered_one(severity)})
    params.update({'confidence': _lowered_one(confidence)})
    params.update({'category': category if category else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_detection_rule_details(config, params):
    ndr = FortiNDR(config)
    rule_uuid = params.pop('rule_uuid')
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'rules/{0}'.format(rule_uuid)
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def get_detection_rule_events(config, params):
    ndr = FortiNDR(config)
    cloud_region = detection_cloud_region(config)
    endpoint = cloud_region + 'rules/{0}/events'.format(params.pop('rule_uuid'))
    params.update({'account_uuid': config.get('account_uuid') if config.get('account_uuid') else ''})
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def add_annotation(config, params):
    ndr = FortiNDR(config)
    cloud_region = annotation_cloud_region(config)
    endpoint = cloud_region
    params.update(
        {'account_uuid': params.get('account_uuid') or config.get('account_uuid') or ''})
    data = build_payload(params)
    response = ndr.make_rest_call(endpoint, method="POST", data=json.dumps(data), params={})
    return response


def retrieve_annotations(config, params):
    ndr = FortiNDR(config)
    cloud_region = annotation_cloud_region(config)
    endpoint = cloud_region
    params = build_payload(params)
    response = ndr.make_rest_call(endpoint, params=params)
    return response


def modify_annotation(config, params):
    ndr = FortiNDR(config)
    cloud_region = annotation_cloud_region(config)
    endpoint = cloud_region + '{0}'.format(params.pop('annotation_uuid'))
    data = build_payload(params.get('annotation'))
    response = ndr.make_rest_call(endpoint, method="PUT", data=json.dumps(data), params={})
    return response


def delete_annotation(config, params):
    ndr = FortiNDR(config)
    cloud_region = annotation_cloud_region(config)
    endpoint = cloud_region + '{0}'.format(params.get('annotation_uuid'))
    response = ndr.make_rest_call(endpoint, method="DELETE", params={})
    if response:
        return {"result": "Annotation not found"}
    else:
        return {"result": "Successfully deleted the annotation: {0}".format(params.get('annotation_uuid'))}


def retrieve_annotation_for_entities(config, params):
    ndr = FortiNDR(config)
    cloud_region = annotation_bulk_cloud_region(config)
    endpoint = cloud_region + 'annotation_by_entity'
    data = build_payload(params)
    response = ndr.make_rest_call(endpoint, method="POST", data=json.dumps(data), params={})
    return response


def add_or_replace_entities_to_annotation(config, params):
    ndr = FortiNDR(config)
    cloud_region = annotation_cloud_region(config)
    endpoint = cloud_region + '{0}/entity'.format(params.pop('annotation_uuid'))
    data = {
        "entities": params.pop('entities')
    }
    response = ndr.make_rest_call(endpoint, method="POST", data=json.dumps(data), params=params)
    return response


def execute_an_api_call(config, params):
    try:
        ndr = FortiNDR(config)
        endpoint = params.get("endpoint")
        headers = {'Content-Type': 'application/json', 'Authorization': 'IBToken ' + ndr.api_key}
        http_method = params.get("method")
        query_params = params.get("query_params") if params.get("query_params") else {}
        payload = json.dumps(params.get("payload")) if params.get("payload") else {}
        logger.debug("Payload: {0}".format(payload))
        response = requests.request(method=http_method, url=endpoint, headers=headers, data=payload, params=query_params, verify=ndr.verify_ssl)
        if response.ok or response.status_code == 204:
            if 'json' in str(response.headers):
                return response.json()
            else:
                return dict()
    except Exception as err:
        logger.exception("{0}".format(str(err)))
        raise ConnectorError("{0}".format(str(err)))


def login(config, params):
    ndr = FortiNDR(config)
    cloud_region = sensor_cloud_region(config)
    endpoint = cloud_region + 'sensors'
    headers = {'Content-Type': 'application/json', 'Authorization': 'IBToken ' + ndr.api_key}
    response = requests.request(method='GET', url=endpoint, headers=headers, verify=ndr.verify_ssl)
    if response.ok:
        return response.json()
    else:
        raise ConnectorError('Invalid Credentials')


def _check_health(config):
    try:
        response = get_sensors(config, params={'account_uuid': config.get('account_uuid')}) if config.get(
            'account_uuid') else login(config, params={})
        if response and response.get("sensors") is not None:
            return True
        else:
            raise ConnectorError('Invalid Account UUID')
    except Exception as err:
        raise ConnectorError("{0}".format(str(err)))


operations = {
    'get_detection_events': get_detection_events,
    'get_detection_rule_indicators': get_detection_rule_indicators,
    'get_pcap_tasks': get_pcap_tasks,
    'download_pcap_task_file': download_pcap_task_file,
    'terminate_pcap_task': terminate_pcap_task,
    'delete_pcap_task': delete_pcap_task,
    'get_sensors': get_sensors,
    'get_devices_with_detection': get_devices_with_detection,
    'get_telemetry_events': get_telemetry_events,
    'get_telemetry_bandwidth': get_telemetry_bandwidth,
    'get_telemetry_packetstats': get_telemetry_packetstats,
    'get_entity_tracking': get_entity_tracking,
    'get_entity_summary': get_entity_summary,
    'get_entity_pdns': get_entity_pdns,
    'get_detections': get_detections,
    'get_detection_alerts': get_detection_alerts,
    'resolve_detection': resolve_detection,
    'get_detection_rules': get_detection_rules,
    'get_detection_rule_details': get_detection_rule_details,
    'get_detection_rule_events': get_detection_rule_events,
    'add_annotation': add_annotation,
    'retrieve_annotations': retrieve_annotations,
    'modify_annotation': modify_annotation,
    'delete_annotation': delete_annotation,
    'retrieve_annotation_for_entities': retrieve_annotation_for_entities,
    'add_or_replace_entities_to_annotation': add_or_replace_entities_to_annotation,
    'execute_an_api_call': execute_an_api_call
}
