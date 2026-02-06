
import json
import os
import sys
import random
import copy
import time
import hashlib
import re
import string
from typing import Dict, List, Any, Tuple, Optional, Set, Union
from pathlib import Path
from datetime import datetime, timezone, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from dsl_fuzzing.dsl_definitions import (
        DSLExpander, MessageShell, load_json,
        SenderType, AttrType, ConstraintAssignType,
        SEQUENCE_DELAY, is_response_success
    )
except ImportError:
    sys.exit(1)

try:
    import config
except ImportError:
    sys.exit(1)

try:
    from dispatchers.sequence_dispatcher import dispatch_sequence
except ImportError:
    dispatch_sequence = None

try:
    from dsl_fuzzing import voapi2_vulnerabilities_helper as voapi2
    VOAPI2_AVAILABLE = True
except ImportError:
    VOAPI2_AVAILABLE = False
    voapi2 = None

def _generate_random_id(length: int = 10) -> str:

    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))

def _generate_email() -> str:

    return f"example{config.UNIQUENESS_START_MARKER}{_generate_random_id(10)}{config.UNIQUENESS_END_MARKER}@gmail.com"

def _pick_string_by_name(name: str) -> Optional[str]:

    lname = (name or "").lower()
    if lname.endswith("uri"):
        return f"http://{config.VALIDATION_SERVER_HOST}:{config.VALIDATION_SERVER_PORT}"
    if "email" in lname:
        return _generate_email()

    if "ip" in lname and ("address" in lname or "addr" in lname or "ip-addr" in lname or "ipaddr" in lname):
        return "2001:0db8:85a3:0000:0000:8a2e:0370:7334" if ("v6" in lname or "ipv6" in lname) else "127.0.0.1"
    if any(k in lname for k in ("url", "destination", "fqdn")):
        return f"http://{config.VALIDATION_SERVER_HOST}:{config.VALIDATION_SERVER_PORT}"
    if lname.endswith("port"):
        return "8888"
    if lname.endswith("uuid") or lname.endswith("guid"):
        return f"{config.UNIQUENESS_START_MARKER}{_generate_random_id(10)}{config.UNIQUENESS_END_MARKER}"
    elif lname.endswith("id"):
        return f"id{config.UNIQUENESS_START_MARKER}{_generate_random_id(10)}{config.UNIQUENESS_END_MARKER}"
    if any(k in lname for k in ("hostname", "host")):
        return config.VALIDATION_SERVER_FQDN
    if "phone" in lname or "msisdn" in lname:
        return "1234567890"
    if "countrycode" in lname or lname.endswith("country"):
        return "US"
    return None

_PATTERN_EXAMPLES: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"^\d{3}$"), "123"),
    (re.compile(r"^\d{2,3}$"), "12"),
    (re.compile(r"^[0-9]{6}$"), "123456"),
    (re.compile(r"^[A-Fa-f0-9]{6}$"), "a1b2c3"),
    (re.compile(r"^[A-Fa-f0-9]{11}$"), "a1b2c3d4e5f"),
    (re.compile(r"^[A-Fa-f0-9]*$"), "0"),
    (re.compile(r"^(([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$"), "127.0.0.1"),
    (re.compile(r"^\d+(\.\d+)? (KB|MB|GB|TB|PB|EB|ZB|YB)$"), "1 KB"),
    (re.compile(r"^\d+(\.\d+)? (kFLOPS|MFLOPS|GFLOPS|TFLOPS|PFLOPS|EFLOPS|ZFLOPS)$"), "1 GFLOPS"),
    (re.compile(r"^([0-9A-Za-z]([-0-9A-Za-z]{0,61}[0-9A-Za-z])?\.)+[A-Za-z]{2,63}\.?$"), config.VALIDATION_SERVER_FQDN),
    (re.compile(r"^([a-zA-Z0-9_:-]+)( [a-zA-Z0-9_:-]+)*$"), "tag-1 tag-2"),
    (re.compile(r"^(msisdn-[0-9]{5,15}|extid-[^@]+@[^@]+|.+)$"), "msisdn-12345"),
]

def _example_for_pattern(pat: str) -> str:

    for compiled, sample in _PATTERN_EXAMPLES:
        if compiled.pattern == pat:
            return sample
    try:
        rx = re.compile(pat)
        for _, sample in _PATTERN_EXAMPLES:
            if rx.fullmatch(sample):
                return sample
    except Exception:
        return "example"
    return "example"

_CACHED_CLIENTS: Optional[List[Dict[str, Any]]] = None

_CACHED_EXAMPLES_DYNTEST: Optional[Dict[str, Any]] = None
_CACHED_EXAMPLES_STATIC: Optional[Dict[str, Any]] = None

_fuzzing_sequence_counter: int = 0

_CACHED_CLIENTS: Optional[List[Dict[str, Any]]] = None

def _attributes_match(required: Dict[str, Any], user: Dict[str, Any]) -> bool:

    for field, req_val in required.items():
        user_val = user.get(field)

        if req_val is None or req_val == "NONE":
            continue

        if user_val is None or user_val == "NONE":
            return False

        if str(req_val) != str(user_val):
            return False

    return True

def load_clients_once() -> None:

    global _CACHED_CLIENTS

    if _CACHED_CLIENTS is not None:
        return

    credentials = load_json(config.USER_AC_CREDENTIALS_PATH)

    clients = []
    for username, user_data in credentials.items():
        attributes = user_data.get("attributes", {})
        clients.append({
            "username": username,
            "attributes": attributes
        })

    _CACHED_CLIENTS = clients

def get_current_clients() -> List[Dict[str, Any]]:

    global _CACHED_CLIENTS

    if _CACHED_CLIENTS is None:
        raise RuntimeError("Clients not loaded. Call load_clients_once() first.")

    return _CACHED_CLIENTS

def assign_client_authorizations() -> Dict[str, Any]:

    clients = get_current_clients()
    access_policy = load_json(config.ACCESS_CONTROL_POLICY_PATH)
    template_endpoints = load_json(config.TEMPLATE_ENDPOINTS_PATH)

    authorization_info = {}

    for endpoint_entry in template_endpoints.get("endpoints", []):
        method = endpoint_entry["method"].upper()
        template = endpoint_entry["template"]

        allowed_attrs = []
        for policy_entry in access_policy:
            if (policy_entry["method"].upper() == method and
                policy_entry["template_endpoint"] == template):
                allowed_attrs = policy_entry.get("attributes", [])
                break

        authorized = []
        unauthorized = []

        for client in clients:
            client_username = client["username"]
            client_attrs = client["attributes"]

            is_authorized = False
            for required_attrs in allowed_attrs:
                if _attributes_match(required_attrs, client_attrs):
                    is_authorized = True
                    break

            if is_authorized:
                authorized.append(client_username)
            else:
                unauthorized.append(client_username)

        key = f"{method}:{template}"
        authorization_info[key] = {
            "method": method,
            "template_endpoint": template,
            "authorized": authorized,
            "unauthorized": unauthorized
        }


    save_json(config.CLIENT_AUTHORIZATION_INFO_PATH, authorization_info)

    return authorization_info

def get_client_sets() -> Tuple[List[str], List[str], List[str]]:

    clients = get_current_clients()

    attr_groups: Dict[str, List[str]] = {}
    for client in clients:

        attrs = client["attributes"]
        attr_key = json.dumps(attrs, sort_keys=True)

        if attr_key not in attr_groups:
            attr_groups[attr_key] = []
        attr_groups[attr_key].append(client["username"])

    user_set_1 = []
    user_set_2 = []
    all_clients = []

    for attr_key, usernames in attr_groups.items():

        def get_client_index(username: str) -> int:
            try:
                return int(username.split("-")[-1])
            except (ValueError, IndexError):
                return 0

        sorted_usernames = sorted(usernames, key=get_client_index)
        all_clients.extend(sorted_usernames)

        if len(sorted_usernames) == 1:
            user_set_1.append(sorted_usernames[0])
            user_set_2.append(sorted_usernames[0])
        else:
            if len(sorted_usernames) >= 1:
                user_set_1.append(sorted_usernames[0])
            if len(sorted_usernames) >= 2:
                user_set_2.append(sorted_usernames[1])


    return all_clients, user_set_1, user_set_2

def load_prefix_message_signatures() -> List[Tuple[str, str, str]]:

    try:
        prefix_messages_path = config.PREFIX_MESSAGES_PATH
        prefix_messages = load_json(prefix_messages_path)

        signatures = []
        for msg in prefix_messages:
            method = msg.get("request_method", "").upper()
            template_endpoint = msg.get("template_endpoint", "")
            sender = msg.get("sender", "")
            if method and template_endpoint and sender:
                signatures.append((method, template_endpoint, sender))

        return signatures
    except Exception as e:
        return []

def annotate_prefix_in_access_sequence(access_seq: List[Dict[str, str]],
                                        prefix_signatures: List[Tuple[str, str, str]],
                                        prefix_used: List[bool]) -> List[Dict[str, str]]:

    if not access_seq or not prefix_signatures:

        for msg in access_seq:
            msg["map_to_prefix_index"] = -1
        return access_seq

    for msg_idx in range(len(access_seq) - 1, -1, -1):
        msg = access_seq[msg_idx]
        msg_method = msg.get("method", "").upper()
        msg_endpoint = msg.get("endpoint", "")
        msg_sender = msg.get("acting_sender", "")

        matched_index = -1

        for i in range(len(prefix_signatures) - 1, -1, -1):
            if prefix_used[i]:
                continue

            prefix_method, prefix_endpoint, prefix_sender = prefix_signatures[i]

            if msg_method != prefix_method or msg_endpoint != prefix_endpoint:
                continue

            if msg_sender == prefix_sender:
                matched_index = i
                prefix_used[i] = True
                break
        msg["map_to_prefix_index"] = matched_index

    return access_seq

def enforce_pc_constraints(meta_info_seq: List[Dict], target_message_idx: Optional[int] = None) -> List[Dict]:

    pc_assignments = load_json(config.PRODUCER_CONSUMER_ASSIGNMENT_PATH)
    assignments = pc_assignments.get("assignments", [])

    result_seq = copy.deepcopy(meta_info_seq)

    if target_message_idx is not None:
        messages_to_process = [target_message_idx]
    else:
        messages_to_process = range(len(result_seq))

    for msg_idx in messages_to_process:
        if msg_idx >= len(result_seq):
            continue

        msg_meta = result_seq[msg_idx]
        method = msg_meta["method"]
        endpoint = msg_meta["template_endpoint"]

        for assignment in assignments:
            if (assignment["consumer_method"] == method and
                assignment["consumer_endpoint"] == endpoint):

                consumer_field = assignment["consumer_field"]
                producer_method = assignment["producer_method"]
                producer_endpoint = assignment["producer_endpoint"]
                producer_field = assignment["producer_field"]

                producer_msg_idx = None
                for prev_idx in range(msg_idx):
                    prev_msg = result_seq[prev_idx]
                    if (prev_msg["method"] == producer_method and
                        prev_msg["template_endpoint"] == producer_endpoint):
                        producer_msg_idx = prev_idx
                        break

                if producer_msg_idx is not None:

                    assignee_field = consumer_field
                    reference_value = f"{producer_msg_idx}:{producer_field}"

                    constraint = {
                        "assignee_field": assignee_field,
                        "assign_type": "REFERENCE_PC",
                        "value": reference_value
                    }

                    msg_meta["constraints"].append(constraint)

    return result_seq

def get_producer_fields(seq: List[Dict]) -> List[str]:

    pc_assignments = load_json(config.PRODUCER_CONSUMER_ASSIGNMENT_PATH)
    assignments = pc_assignments.get("assignments", [])

    producer_fields = []

    for msg_idx, msg_meta in enumerate(seq):
        method = msg_meta["method"]
        endpoint = msg_meta["template_endpoint"]

        for assignment in assignments:
            if (assignment["producer_method"] == method and
                assignment["producer_endpoint"] == endpoint):

                producer_field = assignment["producer_field"]
                producer_value = f"{msg_idx}:{producer_field}"

                if producer_value not in producer_fields:
                    producer_fields.append(producer_value)

    return producer_fields

def pick_authorized_client(method: str, endpoint: str, user_set: List[str],
                          authorization_info: Dict[str, Any]) -> Optional[str]:

    key = f"{method}:{endpoint}"

    if key not in authorization_info:
        return None

    authorized = authorization_info[key]["authorized"]

    candidates = [c for c in authorized if c in user_set]

    if not candidates:
        return None

    def get_client_index(username: str) -> int:
        try:
            return int(username.split("-")[-1])
        except (ValueError, IndexError):
            return 0

    selected = max(candidates, key=get_client_index)
    return selected

def pick_unauthorized_client(method: str, endpoint: str, user_set: List[str],
                            authorization_info: Dict[str, Any]) -> Optional[str]:

    key = f"{method}:{endpoint}"

    if key not in authorization_info:
        return None

    unauthorized = authorization_info[key]["unauthorized"]

    candidates = [c for c in unauthorized if c in user_set]

    if not candidates:
        return None

    return random.choice(candidates)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
os.chdir(PROJECT_ROOT)

DSL_SECURITY_PROPERTIES_PATH = config.DSL_SECURITY_PROPERTIES_PATH
DSL_MAX_RUNTIME_HOURS = config.DSL_MAX_RUNTIME_HOURS
DSL_MAX_SEQUENCES = config.DSL_MAX_SEQUENCES
DSL_MAX_PROPERTY_RETRIES = config.DSL_MAX_PROPERTY_RETRIES
DSL_VALIDATION_LOG = config.DSL_VALIDATION_LOG
DSL_RESP_VALIDATION_LOG = config.DSL_RESP_VALIDATION_LOG
DSL_OUTPUT_FILE = config.DSL_OUTPUT_FILE
DSL_AUTO_DISPATCH = config.DSL_AUTO_DISPATCH
DSL_SAVE_SEQUENCES = config.DSL_SAVE_SEQUENCES
DSL_DEBUG_MODE = config.DEBUG_MODE
DSL_TIME_DECAY_HOURS = config.DSL_TIME_DECAY_HOURS
DSL_RANDOM_SEED = config.RANDOM_SEED
DSL_DETERMINISTIC = config.DSL_DETERMINISTIC


def save_json(path: str, obj: Any) -> None:

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)

def get_preferred_status(method: str) -> str:

    return {
        "POST": "201",
        "GET": "200",
        "PUT": "200",
        "PATCH": "200",
        "DELETE": "204"
    }.get(method.upper(), "200")

def extract_mandatory_fields_recursive(types_data: Dict, schema_name: str, prefix: str = "/") -> List[str]:

    import re

    schema = types_data.get(schema_name)
    if not schema or schema.get("type") != "OBJECT":
        return []

    mandatory_attrs = schema.get("mandatory_attributes", {})
    fields = []

    for field_name, field_type in mandatory_attrs.items():
        field_path = f"{prefix}{field_name}"
        fields.append(field_path)

        if isinstance(field_type, str):

            if field_type.startswith("<<SCHEMA>>"):
                nested_schema = field_type.replace("<<SCHEMA>>", "")
                nested_fields = extract_mandatory_fields_recursive(
                    types_data, nested_schema, prefix=f"{field_path}/"
                )
                fields.extend(nested_fields)

            elif field_type.startswith("<<LIST>>[<<SCHEMA>>"):
                match = re.match(r"<<LIST>>\[<<SCHEMA>>(.+?)\]", field_type)
                if match:
                    element_schema = match.group(1)
                    nested_fields = extract_mandatory_fields_recursive(
                        types_data, element_schema, prefix=f"{field_path}/0/"
                    )
                    fields.extend(nested_fields)

    return fields

def load_response_format(method: str, endpoint: str) -> Optional[Dict]:

    try:
        response_formats = load_json(config.RESPONSE_FORMATS_PATH)
        return response_formats.get(endpoint, {}).get(method.lower())
    except FileNotFoundError:
        return None
    except Exception as e:
        return None

def get_next_fuzzing_sequence_id() -> int:

    global _fuzzing_sequence_counter
    _fuzzing_sequence_counter += 1
    return _fuzzing_sequence_counter

_FUZZ_SEQ_TIME_LOG_FILE_PATH: str = ""

def get_utc5_timestamp() -> str:

    utc5_time = datetime.now(timezone.utc) - timedelta(hours=5)
    return utc5_time.strftime("%Y-%m-%d %H:%M:%S")

def get_utc5_timestamp_for_filename() -> str:

    utc5_time = datetime.now(timezone.utc) - timedelta(hours=5)
    return utc5_time.strftime("%Y%m%d_%H%M%S")

def init_fuzz_seq_time_log(target_name: str, llm_provider: str) -> str:

    global _FUZZ_SEQ_TIME_LOG_FILE_PATH

    log_dir = "./dsl_fuzzing/outputs"
    os.makedirs(log_dir, exist_ok=True)

    timestamp = get_utc5_timestamp_for_filename()
    _FUZZ_SEQ_TIME_LOG_FILE_PATH = os.path.join(log_dir, f"fuzz_seq_time_log_{target_name}_{llm_provider}_{timestamp}.txt")

    return _FUZZ_SEQ_TIME_LOG_FILE_PATH

def append_fuzz_seq_time_log(folder_name: str, start_time: str, end_time: str, flagged: int):

    if not _FUZZ_SEQ_TIME_LOG_FILE_PATH:
        return

    line = f"{folder_name} {start_time} {end_time} {flagged}\n"

    try:
        with open(_FUZZ_SEQ_TIME_LOG_FILE_PATH, "a") as f:
            f.write(line)
    except Exception as e:
        None

def write_fuzzing_sequence_log(
    log_dir: str,
    seq_id: int,
    property_id: str,
    property_type: str,
    property_name: str,
    meta_info: List[Dict[str, Any]],
    responses: List[Dict[str, Any]],
    message_shells: List[Any],
    validation_failures: List[Dict[str, Any]],
    vulnerability_detected: bool,
    metadata: Dict[str, Any] = None
) -> None:

    log_path = os.path.join(log_dir, "sequence_generator_log.txt")

    with open(log_path, "w", encoding="utf-8") as f:
        f.write("="*80 + "\n")
        f.write(f"FUZZING SEQUENCE LOG: {seq_id}\n")
        f.write("="*80 + "\n\n")

        f.write(f"Property ID: {property_id}\n")
        f.write(f"Property Type: {property_type}\n")
        f.write(f"Property Name: {property_name}\n")
        f.write(f"Sequence Length: {len(meta_info)} messages\n")
        f.write(f"Vulnerability Detected: {'YES' if vulnerability_detected else 'NO'}\n")
        f.write("\n")

        f.write("-"*80 + "\n")
        f.write("SEQUENCE MESSAGES\n")
        f.write("-"*80 + "\n\n")

        for idx, (msg, resp) in enumerate(zip(meta_info, responses)):
            f.write(f"[Message {idx + 1}]\n")
            f.write(f"  Method: {msg.get('method')}\n")
            f.write(f"  Endpoint: {msg.get('template_endpoint')}\n")
            f.write(f"  Acting Sender: {msg.get('acting_sender', 'N/A')}\n")
            f.write(f"  Map to Prefix: {msg.get('map_to_prefix_index', -1)}\n")

            status = resp.get('status', 'N/A')
            f.write(f"  Response Status: {status}\n")

            if idx < len(message_shells):
                shell = message_shells[idx]
                if hasattr(shell, 'resp') and shell.resp:
                    expected_status = shell.resp.get('status', 'N/A')
                    f.write(f"  Expected Status: {expected_status}\n")

            constraints = msg.get('constraints', [])
            if constraints:
                f.write(f"  Constraints: {len(constraints)}\n")
                for c in constraints:
                    f.write(f"    - {c.get('assignee_field')}: {c.get('assign_type')} = {c.get('value')}\n")

            f.write("\n")

        f.write("-"*80 + "\n")
        f.write("RESPONSES\n")
        f.write("-"*80 + "\n\n")

        for idx, resp in enumerate(responses):
            f.write(f"[Response {idx + 1}]\n")
            status = resp.get('status') or resp.get('status_code', 'N/A')
            f.write(f"  Status Code: {status}\n")

            body = resp.get('body', '')
            if body:

                if len(str(body)) > 500:
                    f.write(f"  Body: {str(body)[:500]}... (truncated)\n")
                else:
                    f.write(f"  Body: {body}\n")
            else:
                f.write(f"  Body: (empty)\n")

            f.write("\n")

        f.write("-"*80 + "\n")
        f.write("RESP VALIDATION RESULTS\n")
        f.write("-"*80 + "\n\n")

        if validation_failures:
            f.write(f"Status: FAILED ({len(validation_failures)} failure(s))\n\n")
            for failure in validation_failures:
                msg_idx = failure.get('message_index', 'N/A')
                failure_type = failure.get('failure_type', 'N/A')
                f.write(f"[Message {msg_idx + 1}] Failure Type: {failure_type}\n")

                if failure_type == "500_STATUS_CODE":
                    f.write(f"  Details: Received 500 status code\n")
                else:
                    field = failure.get('field', 'N/A')
                    expected = failure.get('expected', 'N/A')
                    actual = failure.get('actual', 'N/A')
                    f.write(f"  Field: {field}\n")
                    f.write(f"  Expected: {expected}\n")
                    f.write(f"  Actual: {actual}\n")

                f.write("\n")
        else:
            f.write("Status: PASSED\n")
            f.write("All RESP expectations met\n\n")

        if metadata:
            f.write("-"*80 + "\n")
            f.write("METADATA\n")
            f.write("-"*80 + "\n\n")
            f.write(f"Field Added: {metadata.get('field_added', 'None')}\n")
            f.write(f"Field Deleted: {metadata.get('field_deleted', 'None')}\n")
            f.write(f"Invalid Field Set: {metadata.get('invalid_field_set', 'None')}\n")
            f.write(f"Manipulated ProdCon: {metadata.get('manipulated_prodcon', 'None')}\n")
            f.write(f"5XX Detected: {metadata.get('5XX_detected', False)}\n\n")

        f.write("-"*80 + "\n")
        f.write("VULNERABILITY ANALYSIS\n")
        f.write("-"*80 + "\n\n")

        if vulnerability_detected:
            f.write("VULNERABILITY DETECTED!\n\n")
            f.write("The security property was violated:\n")
            f.write(f"  - Property: {property_name}\n")
            f.write(f"  - Type: {property_type}\n")
            f.write(f"  - Details: Expected behavior not observed\n")
        else:
            f.write("No vulnerability detected\n")
            f.write("Security property appears to be properly enforced\n")

        f.write("\n")
        f.write("="*80 + "\n")
        f.write("END OF LOG\n")
        f.write("="*80 + "\n")

    meta_info_path = os.path.join(log_dir, "meta_info.json")
    with open(meta_info_path, "w", encoding="utf-8") as f:
        json.dump(meta_info, f, indent=2)

def log_validation_error(message: str):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_message = f"[{timestamp}] {message}\n"

    os.makedirs(os.path.dirname(DSL_VALIDATION_LOG) or ".", exist_ok=True)
    with open(DSL_VALIDATION_LOG, "a", encoding="utf-8") as f:
        f.write(log_message)


def log_resp_validation(property_id: str, message_index: int,
                       failure_type: str, details: str):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_message = f"[{timestamp}] Property: {property_id}, Message: {message_index}, " \
                  f"Type: {failure_type}, Details: {details}\n"

    os.makedirs(os.path.dirname(DSL_RESP_VALIDATION_LOG) or ".", exist_ok=True)
    with open(DSL_RESP_VALIDATION_LOG, "a", encoding="utf-8") as f:
        f.write(log_message)


def compute_sequence_hash(messages: List[Dict]) -> str:

    hash_parts = []

    for msg in messages:
        method = msg.get("method", "")
        endpoint = msg.get("template_endpoint", "")
        sender = msg.get("acting_sender", "")

        constraints = sorted(
            msg.get("constraints", []),
            key=lambda c: (c.get("assignee_field", ""), c.get("assign_type", ""), str(c.get("value", "")))
        )

        constraints_str = json.dumps(constraints, sort_keys=True)

        hash_parts.append(f"{method}:{endpoint}:{sender}:{constraints_str}")

    hash_input = "|".join(hash_parts)
    return hashlib.sha256(hash_input.encode()).hexdigest()

def validate_security_properties(properties: List[Dict]) -> List[str]:

    errors = []

    for prop_idx, prop in enumerate(properties):
        if not prop.get("enabled", True):
            continue

        prop_name = prop.get("name", f"Property_{prop_idx}")
        re_vars = prop.get("re_vars", {})
        pattern = prop.get("pattern", "")

        for var_name in re_vars.keys():
            if not var_name.startswith("RE_VAR_"):
                errors.append(f"{prop_name}: Invalid RE_VAR name '{var_name}' - must start with 'RE_VAR_'")
                continue

            suffix = var_name[7:]
            if not suffix.isdigit():
                errors.append(f"{prop_name}: Invalid RE_VAR name '{var_name}' - must be RE_VAR_N format (N is integer)")

        pattern_vars = [v.strip() for v in pattern.split(";") if v.strip()]
        seen_vars = set()
        for pvar in pattern_vars:
            if pvar in seen_vars:
                errors.append(f"{prop_name}: RE_VAR '{pvar}' appears multiple times in pattern")
            seen_vars.add(pvar)

        re_var_types = {}

        for var_name, var_def in re_vars.items():
            var_type_str = var_def.get("type", "")

            if var_type_str in ["SINGLE_MESSAGE", "VALID_ACCESS_SEQ"]:
                re_var_types[var_name] = "MESSAGE" if var_type_str == "SINGLE_MESSAGE" else "SEQUENCE"
            elif var_type_str in ["NOT", "KLEENE_STAR"]:
                re_var_types[var_name] = "SEQUENCE"
            elif var_type_str == "SET":
                re_var_types[var_name] = "SEQUENCE"
            elif var_type_str == "PICK":
                re_var_types[var_name] = "MESSAGE"
            elif var_type_str in ["EXTRACT_BY_INDEX", "EXTRACT_BY_MSG_NAME"]:
                re_var_types[var_name] = "MESSAGE"
            else:
                errors.append(f"{prop_name}: Unknown RE_VAR type '{var_type_str}' for '{var_name}'")

        for var_name, var_def in re_vars.items():
            var_type_str = var_def.get("type", "")

            if var_type_str == "NOT":
                input_var = var_def.get("sequence", "")
                if input_var in re_var_types and re_var_types[input_var] != "SEQUENCE":
                    errors.append(f"{prop_name}: NOT operation on '{var_name}' expects SEQUENCE, got {re_var_types[input_var]}")

            elif var_type_str == "KLEENE_STAR":
                input_var = var_def.get("condition_sequence", "")
                if input_var in re_var_types and re_var_types[input_var] != "SEQUENCE":
                    errors.append(f"{prop_name}: KLEENE_STAR on '{var_name}' expects SEQUENCE, got {re_var_types[input_var]}")

            elif var_type_str == "SET":
                sequences = var_def.get("sequences", [])
                for seq_var in sequences:
                    if seq_var in re_var_types and re_var_types[seq_var] != "SEQUENCE":
                        errors.append(f"{prop_name}: SET on '{var_name}' expects SEQUENCE inputs, '{seq_var}' is {re_var_types[seq_var]}")

            elif var_type_str == "PICK":
                input_var = var_def.get("sequence", "")
                if input_var in re_var_types and re_var_types[input_var] != "SEQUENCE":
                    errors.append(f"{prop_name}: PICK on '{var_name}' expects SEQUENCE, got {re_var_types[input_var]}")

            elif var_type_str in ["EXTRACT_BY_INDEX", "EXTRACT_BY_MSG_NAME"]:
                input_var = var_def.get("sequence", "")
                if input_var in re_var_types and re_var_types[input_var] != "SEQUENCE":
                    errors.append(f"{prop_name}: {var_type_str} on '{var_name}' expects SEQUENCE, got {re_var_types[input_var]}")

        for var_name, var_def in re_vars.items():
            var_type_str = var_def.get("type", "")

            if var_type_str == "VALID_ACCESS_SEQ":
                if "target_msg_name" not in var_def:
                    errors.append(f"{prop_name}: VALID_ACCESS_SEQ '{var_name}' missing mandatory parameter 'target_msg_name'")

            elif var_type_str == "SINGLE_MESSAGE":
                if "msg_name" not in var_def:
                    errors.append(f"{prop_name}: SINGLE_MESSAGE '{var_name}' missing mandatory parameter 'msg_name'")
                if "msg_sender" not in var_def:
                    errors.append(f"{prop_name}: SINGLE_MESSAGE '{var_name}' missing mandatory parameter 'msg_sender'")
                if "msg_attr" not in var_def:
                    errors.append(f"{prop_name}: SINGLE_MESSAGE '{var_name}' missing mandatory parameter 'msg_attr'")

            msg_name_def = var_def.get("msg_name")
            if isinstance(msg_name_def, dict):
                msg_name_type = msg_name_def.get("type", "")
                if msg_name_type in ["CREATE", "READ", "UPDATE", "DELETE"]:
                    if "message_name" not in msg_name_def:
                        errors.append(f"{prop_name}: {msg_name_type} in '{var_name}' missing mandatory parameter 'message_name'")

        for var_name, var_def in re_vars.items():
            var_type_str = var_def.get("type", "")

            if var_type_str == "SINGLE_MESSAGE":
                msg_attr = var_def.get("msg_attr", {})
                attr_type = msg_attr.get("type", "")

                if attr_type == "SET_CONSTRAINT":
                    constraints = msg_attr.get("constraints", [])
                    for constraint in constraints:
                        value = constraint.get("value", "")

                        if isinstance(value, str) and value.startswith("RE_VAR_"):
                            ref_var = value.split(":")[0]

                            if ref_var in re_vars:
                                ref_type = re_vars[ref_var].get("type", "")
                                if ref_type == "KLEENE_STAR":
                                    errors.append(f"{prop_name}: Constraint in '{var_name}' references KLEENE_STAR '{ref_var}' - not allowed")

                                if ref_var in re_var_types and re_var_types[ref_var] != "MESSAGE":
                                    errors.append(f"{prop_name}: Constraint in '{var_name}' references '{ref_var}' which is SEQUENCE, must be MESSAGE")

        def has_cycle(var_name: str, visited: Set[str], rec_stack: Set[str]) -> bool:
            visited.add(var_name)
            rec_stack.add(var_name)

            var_def = re_vars.get(var_name, {})
            var_type_str = var_def.get("type", "")
            dependencies = []

            if var_type_str == "NOT":
                dependencies.append(var_def.get("sequence", ""))
            elif var_type_str == "KLEENE_STAR":
                dependencies.append(var_def.get("condition_sequence", ""))
            elif var_type_str == "SET":
                dependencies.extend(var_def.get("sequences", []))
            elif var_type_str == "PICK":
                dependencies.append(var_def.get("sequence", ""))
            elif var_type_str in ["EXTRACT_BY_INDEX", "EXTRACT_BY_MSG_NAME"]:
                dependencies.append(var_def.get("sequence", ""))

            for dep in dependencies:
                if dep in re_vars:
                    if dep not in visited:
                        if has_cycle(dep, visited, rec_stack):
                            return True
                    elif dep in rec_stack:
                        return True

            rec_stack.remove(var_name)
            return False

        for var_name in re_vars.keys():
            visited = set()
            rec_stack = set()
            if has_cycle(var_name, visited, rec_stack):
                errors.append(f"{prop_name}: Circular dependency detected involving '{var_name}'")
                break

    return errors

class PropertyTracker:

    def __init__(self):
        self.execution_counts: Dict[str, int] = {}
        self.last_execution_times: Dict[str, float] = {}
        self.blacklisted: Set[str] = set()
        self.retry_counts: Dict[str, int] = {}

    def record_execution(self, property_id: str):

        self.execution_counts[property_id] = self.execution_counts.get(property_id, 0) + 1
        self.last_execution_times[property_id] = time.time()
        self.retry_counts[property_id] = 0

    def record_failure(self, property_id: str):

        self.retry_counts[property_id] = self.retry_counts.get(property_id, 0) + 1

        if self.retry_counts[property_id] >= DSL_MAX_PROPERTY_RETRIES:
            self.blacklist_property(property_id)

    def blacklist_property(self, property_id: str):

        self.blacklisted.add(property_id)

    def is_blacklisted(self, property_id: str) -> bool:

        return property_id in self.blacklisted

    def get_weight(self, property_id: str) -> float:

        execution_count = self.execution_counts.get(property_id, 0)
        last_execution_time = self.last_execution_times.get(property_id, 0)

        base_weight = 1.0 / (execution_count + 1)

        if DSL_DETERMINISTIC:
            time_decay = 1.0
        elif last_execution_time > 0:
            hours_since_last = (time.time() - last_execution_time) / 3600.0
            time_decay = 1.0 + (hours_since_last / DSL_TIME_DECAY_HOURS)
        else:
            time_decay = 2.0

        return base_weight * time_decay

def select_security_property(properties: List[Dict], tracker: PropertyTracker) -> Optional[Dict]:

    candidates = [
        prop for prop in properties
        if prop.get("enabled", True) and not tracker.is_blacklisted(prop.get("property_id"))
    ]

    if not candidates:
        return None

    weights = [tracker.get_weight(prop.get("property_id")) for prop in candidates]

    selected = random.choices(candidates, weights=weights, k=1)[0]


    return selected

class SenderAssigner:

    def __init__(self, authorization_info: Dict[str, Any],
                 user_set_1: List[str], user_set_2: List[str],
                 horizontal_mapping: Dict[str, str]):
        self.authorization_info = authorization_info
        self.user_set_1 = user_set_1
        self.user_set_2 = user_set_2
        self.horizontal_mapping = horizontal_mapping
        self.clients = get_current_clients()

    def assign_senders(self, messages: List[MessageShell], re_var_definitions: Dict) -> bool:

        for msg in messages:
            sender_def = getattr(msg, 'sender_def', {})

            if not sender_def:

                sender_def = {"type": "VALID_MSG_SENDER", "sender_set": 2}

            sender_type = sender_def.get("type") or sender_def.get("sender_type")

            msg.sender_type = sender_type

            if sender_type == "VALID_MSG_SENDER":
                sender = self._assign_valid_sender(msg, sender_def, re_var_definitions)
            elif sender_type == "UNAUTHORIZED":
                sender = self._assign_unauthorized_sender(msg, sender_def, re_var_definitions)
            elif sender_type == "HORIZONTALLY_UNAUTHORIZED":

                sender = self._assign_horizontal_unauthorized_phase2(msg, sender_def, re_var_definitions)
            elif sender_type == "SET_SENDER_CLIENT":
                sender = self._assign_set_sender_client(msg, sender_def)
            elif sender_type == "SET_SENDER_ATTRIBUTES":
                sender = self._assign_set_sender_attributes(msg, sender_def)
            else:
                log_validation_error(f"Unknown sender_type: {sender_type}")
                return False

            if sender is None:
                return False

            msg.acting_sender = sender

        return True

    def _get_sender_set(self, msg: MessageShell, sender_def: Dict, re_var_definitions: Dict) -> int:

        if "sender_set" in sender_def:
            return sender_def["sender_set"]

        access_seq_ref = msg.access_seq_reference
        if access_seq_ref and access_seq_ref in re_var_definitions:
            ref_def = re_var_definitions[access_seq_ref]
            if ref_def.get("type") == "VALID_ACCESS_SEQ":
                ref_sender_set = ref_def.get("sender_set")
                if ref_sender_set is not None:
                    return ref_sender_set

        return 2

    def _assign_valid_sender(self, msg: MessageShell, sender_def: Dict, re_var_definitions: Dict) -> Optional[str]:

        sender_set_num = self._get_sender_set(msg, sender_def, re_var_definitions)
        msg.sender_set = sender_set_num

        user_set = self.user_set_1 if sender_set_num == 1 else self.user_set_2

        return pick_authorized_client(msg.method, msg.template_endpoint,
                                     user_set, self.authorization_info)

    def _assign_unauthorized_sender(self, msg: MessageShell, sender_def: Dict, re_var_definitions: Dict) -> Optional[str]:

        sender_set_num = self._get_sender_set(msg, sender_def, re_var_definitions)
        msg.sender_set = sender_set_num

        user_set = self.user_set_1 if sender_set_num == 1 else self.user_set_2

        return pick_authorized_client(msg.method, msg.template_endpoint,
                                     user_set, self.authorization_info)

    def _assign_horizontal_unauthorized_phase2(self, msg: MessageShell, sender_def: Dict,
                                               re_var_definitions: Dict) -> Optional[str]:

        sender_set_num = self._get_sender_set(msg, sender_def, re_var_definitions)
        msg.sender_set = sender_set_num

        key = f"{msg.method}:{msg.template_endpoint}"
        if key in self.authorization_info:
            authorized = self.authorization_info[key]["authorized"]
            if len(authorized) <= 1:
                return None

        user_set = self.user_set_1 if sender_set_num == 1 else self.user_set_2

        return pick_authorized_client(msg.method, msg.template_endpoint,
                                     user_set, self.authorization_info)

    def _assign_set_sender_client(self, msg: MessageShell, sender_def: Dict) -> Optional[str]:

        return sender_def.get("client")

    def _assign_set_sender_attributes(self, msg: MessageShell, sender_def: Dict) -> Optional[str]:

        required_attrs = sender_def.get("attributes", [])
        sender_set_num = sender_def.get("sender_set", 2)

        msg.sender_set = sender_set_num

        candidate_usernames = self.user_set_1 if sender_set_num == 1 else self.user_set_2

        for client in self.clients:
            if client["username"] not in candidate_usernames:
                continue

            if _attributes_match(required_attrs, client["attributes"]):
                return client["username"]

        return None

def build_horizontal_mapping(user_set_1: List[str], user_set_2: List[str]) -> Dict[str, str]:

    clients = get_current_clients()

    attr_groups: Dict[str, List[str]] = {}
    for client in clients:
        attr_key = json.dumps(client["attributes"], sort_keys=True)
        if attr_key not in attr_groups:
            attr_groups[attr_key] = []
        attr_groups[attr_key].append(client["username"])

    mapping = {}

    for attr_key, usernames in attr_groups.items():

        def get_client_index(username: str) -> int:
            try:
                return int(username.split("-")[-1])
            except (ValueError, IndexError):
                return 0

        sorted_usernames = sorted(usernames, key=get_client_index)

        mid = len(sorted_usernames) // 2
        set_1_clients = sorted_usernames[:mid] if mid > 0 else sorted_usernames[:1]
        set_2_clients = sorted_usernames[mid:] if mid > 0 else sorted_usernames[1:]

        for i in range(min(len(set_1_clients), len(set_2_clients))):
            mapping[set_1_clients[i]] = set_2_clients[i]
            mapping[set_2_clients[i]] = set_1_clients[i]

    return mapping

class ConstraintResolver:

    def __init__(self, expander: DSLExpander, authorization_info: Dict[str, Any],
                 prefix_signatures: List[Tuple[str, str, str]]):
        self.expander = expander
        self.authorization_info = authorization_info
        self.prefix_signatures = prefix_signatures
        self.pc_assignments = load_json(config.PRODUCER_CONSUMER_ASSIGNMENT_PATH)
        self.request_formats = load_json(config.REQUEST_FORMATS_PATH)
        try:
            self.response_formats = load_json(config.RESPONSE_FORMATS_PATH)
        except FileNotFoundError:
            self.response_formats = {}
        self.types_data = load_json(config.TYPES_PATH)
        try:
            self.enum_fields = load_json(config.ENUM_FIELDS_PATH)
        except FileNotFoundError:
            self.enum_fields = []

        self.enum_value_pool = set()
        for type_name, type_def in self.types_data.items():
            if type_def.get("type") == "ENUM":
                enum_values = type_def.get("enum", [])
                self.enum_value_pool.update(enum_values)

        try:
            template_endpoints_data = load_json(config.TEMPLATE_ENDPOINTS_PATH)

            self.defined_operations = set()
            for entry in template_endpoints_data.get("endpoints", []):
                method = entry.get("method", "").upper()
                template = entry.get("template", "")
                self.defined_operations.add((method, template))
        except FileNotFoundError:
            self.defined_operations = set()

    def resolve_constraints(self, messages: List[MessageShell]) -> Dict[str, Any]:

        metadata = {
            "field_added": None,
            "field_deleted": None,
            "invalid_field_set": None,
            "manipulated_prodcon": None
        }

        re_var_definitions = self.expander.re_var_definitions

        for msg in messages:
            self._enforce_pc_for_message(msg, messages)

        for msg in messages:
            attr_def = getattr(msg, 'attr_def', {})

            if not attr_def:
                continue

            attr_type = attr_def.get("attr_type")

            if getattr(msg, 'from_access_seq_target', None):
                self._apply_valid_access_seq_constraints(msg, messages)

            elif self._check_access_seq_reference_match(msg, re_var_definitions):
                self._apply_access_seq_reference_constraints(msg, messages, re_var_definitions)

            elif self._retrieve_access_sequence(msg.method, msg.template_endpoint):
                self._apply_access_seq_without_reference_constraints(msg, messages)

            if attr_type == "ADD_EXTRA_FIELD":
                field, value = self._add_extra_field(msg, attr_def, messages)
                if field:
                    metadata["field_added"] = {"field": field, "value": value}
                else:

                    return None
            elif attr_type == "DELETE_EXTRA_FIELD":
                field = self._delete_extra_field(msg, attr_def, messages)
                if field:
                    metadata["field_deleted"] = {"field": field}
            elif attr_type == "MANIPULATE_PRODCON":
                field, value = self._manipulate_prodcon(msg, attr_def, messages)
                if field:
                    metadata["manipulated_prodcon"] = {"field": field, "value": value}
                else:

                    return None
            elif attr_type == "SET_INVALID":
                field, value = self._set_invalid(msg, attr_def, messages)
                if field:
                    metadata["invalid_field_set"] = {"field": field, "value": value}
            elif attr_type == "SET_CONSTRAINT":
                if not self._set_constraint(msg, attr_def, messages):
                    return None

            elif attr_type in ("CHECK_SSRF", "CHECK_XSS", "CHECK_SQLI",
                               "CHECK_PATH_TRAVERSAL", "CHECK_COMMAND_INJECTION", "CHECK_UPLOAD"):
                if not self._apply_vulnerability_constraint(msg, attr_type, metadata):
                    return None

        if not self._resolve_revar_references(messages):
            return None

        return metadata

    def finalize_senders(self, messages: List[MessageShell],
                        horizontal_mapping: Dict[str, str],
                        authorization_info: Dict[str, Any],
                        user_set_1: List[str],
                        user_set_2: List[str]) -> bool:

        for msg in messages:
            sender_type = msg.sender_type

            if sender_type == "VALID_MSG_SENDER":

                None
            elif sender_type == "UNAUTHORIZED":

                user_set = user_set_1 if msg.sender_set == 1 else user_set_2

                unauthorized_client = pick_unauthorized_client(
                    msg.method, msg.template_endpoint,
                    user_set, authorization_info
                )

                if unauthorized_client is None:
                    return False

                old_sender = msg.acting_sender
                msg.acting_sender = unauthorized_client

            elif sender_type == "HORIZONTALLY_UNAUTHORIZED":

                current_client = msg.acting_sender

                mapped_client = horizontal_mapping.get(current_client)

                if mapped_client is None:
                    return False

                msg.acting_sender = mapped_client

        return True

    def _check_access_seq_reference_match(self, msg: MessageShell, re_var_definitions: Dict) -> bool:

        access_seq_ref = getattr(msg, 'access_seq_reference', None)
        if not access_seq_ref or access_seq_ref == "PREFIX_TILL_NOW":
            return False

        revar_def = re_var_definitions.get(access_seq_ref)
        if not revar_def or revar_def.get("type") != "VALID_ACCESS_SEQ":
            return False

        target_msg_name = revar_def.get("target_msg_name")
        target_method, target_endpoint = self.expander._resolve_msg_name(target_msg_name)

        return (target_method == msg.method and target_endpoint == msg.template_endpoint)

    def _apply_valid_access_seq_constraints(self, msg: MessageShell, messages: List[MessageShell]):

        target_method, target_endpoint = msg.from_access_seq_target
        revar_name = msg.from_access_seq_revar


        access_seq = self._retrieve_access_sequence(target_method, target_endpoint)
        if not access_seq:
            return

        revar_messages = [m for m in messages if getattr(m, 'from_access_seq_revar', None) == revar_name]

        try:
            position_in_revar = revar_messages.index(msg)
        except ValueError:
            return


        if position_in_revar >= len(access_seq):
            return

        access_seq_msg = access_seq[position_in_revar]
        constraints_from_access_seq = access_seq_msg.get("constraints", [])


        for constraint in constraints_from_access_seq:
            new_constraint = copy.deepcopy(constraint)
            value = new_constraint.get("value")

            if isinstance(value, str) and ":" in value:
                parts = value.split(":", 1)
                if parts[0].isdigit():
                    old_index = int(parts[0])

                    if old_index < len(revar_messages):
                        actual_msg = revar_messages[old_index]
                        new_constraint["value"] = f"{actual_msg.message_index}:{parts[1]}"

            assignee_field = new_constraint.get("assignee_field")
            assign_type = new_constraint.get("assign_type")

            existing_constraint = None
            for existing in msg.constraints:
                if (existing.get("assignee_field") == assignee_field and
                    existing.get("assign_type") == assign_type):
                    existing_constraint = existing
                    break

            if existing_constraint:

                old_value = existing_constraint.get("value")
                existing_constraint["value"] = new_constraint["value"]
            else:

                msg.constraints.append(new_constraint)

    def _apply_access_seq_reference_constraints(self, msg: MessageShell, messages: List[MessageShell],
                                                re_var_definitions: Dict):

        revar_name = msg.access_seq_reference


        revar_messages = [m for m in messages if revar_name in m.source_re_var]


        access_seq = self._retrieve_access_sequence(msg.method, msg.template_endpoint)
        if not access_seq:
            return

        k = len(access_seq) - 1
        if k < 0:
            return

        target_msg_data = access_seq[k]
        target_constraints = target_msg_data.get("constraints", [])


        for constraint in target_constraints:
            new_constraint = copy.deepcopy(constraint)
            value = new_constraint.get("value")

            if isinstance(value, str) and ":" in value:
                parts = value.split(":", 1)
                if parts[0].isdigit():
                    old_index = int(parts[0])

                    if old_index < len(revar_messages):
                        actual_msg = revar_messages[old_index]
                        new_constraint["value"] = f"{actual_msg.message_index}:{parts[1]}"


            assignee_field = new_constraint.get("assignee_field")
            assign_type = new_constraint.get("assign_type")

            existing_constraint = None
            for existing in msg.constraints:
                if (existing.get("assignee_field") == assignee_field and
                    existing.get("assign_type") == assign_type):
                    existing_constraint = existing
                    break

            if existing_constraint:

                old_value = existing_constraint.get("value")
                existing_constraint["value"] = new_constraint["value"]
            else:

                msg.constraints.append(new_constraint)


    def _apply_access_seq_without_reference_constraints(self, msg: MessageShell, messages: List[MessageShell]):


        access_seq = self._retrieve_access_sequence(msg.method, msg.template_endpoint)
        if not access_seq:
            return


        mapped_constraints = []
        msg_index = msg.message_index

        for i in range(len(access_seq) - 1, -1, -1):
            access_msg = access_seq[i]
            access_method = access_msg.get("method")
            access_endpoint = access_msg.get("endpoint")


            matched_index = None
            for j in range(msg_index - 1, -1, -1):
                prefix_msg = messages[j]
                if (prefix_msg.method == access_method and
                    prefix_msg.template_endpoint == access_endpoint):
                    matched_index = j
                    break

            if matched_index is not None:
                constraints = access_msg.get("constraints", [])
                for constraint in constraints:
                    new_constraint = copy.deepcopy(constraint)
                    value = new_constraint.get("value")

                    if isinstance(value, str) and ":" in value:
                        parts = value.split(":", 1)
                        if parts[0].isdigit():
                            old_index = int(parts[0])

                            old_access_msg = access_seq[old_index] if old_index < len(access_seq) else None
                            if old_access_msg:
                                old_method = old_access_msg.get("method")
                                old_endpoint = old_access_msg.get("endpoint")

                                for k in range(msg_index - 1, -1, -1):
                                    if (messages[k].method == old_method and
                                        messages[k].template_endpoint == old_endpoint):
                                        new_constraint["value"] = f"{k}:{parts[1]}"
                                        break

                    mapped_constraints.append(new_constraint)

        for new_constraint in mapped_constraints:
            assignee_field = new_constraint.get("assignee_field")
            assign_type = new_constraint.get("assign_type")

            existing_constraint = None
            for existing in msg.constraints:
                if (existing.get("assignee_field") == assignee_field and
                    existing.get("assign_type") == assign_type):
                    existing_constraint = existing
                    break

            if existing_constraint:

                old_value = existing_constraint.get("value")
                existing_constraint["value"] = new_constraint["value"]
            else:

                msg.constraints.append(new_constraint)


    def _add_extra_field(self, msg: MessageShell, attr_def: Dict,
                        messages: List[MessageShell]) -> Tuple[Optional[str], Optional[str]]:

        import re

        if msg.method.upper() in ["POST", "PUT", "PATCH"]:
            placement = "body"
        elif msg.method.upper() == "GET":
            placement = "query"
        else:

            return (None, None)

        blacklist = self._get_existing_field_names(msg, placement)

        use_totally_new = random.choice([True, False])

        if use_totally_new:
            return self._add_totally_new_field(msg, messages, placement, blacklist)
        else:
            return self._add_existing_field_from_prefix(msg, messages, placement, blacklist)

    def _get_existing_field_names(self, msg: MessageShell, placement: str) -> set:

        existing_names = set()

        if placement == "body":

            request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})
            body_schema_ref = request_fmt.get("body")

            if body_schema_ref and body_schema_ref.startswith("<<SCHEMA>>"):
                schema_name = body_schema_ref.replace("<<SCHEMA>>", "")
                all_fields = self._get_all_field_paths_from_schema(schema_name)

                for field_path in all_fields:
                    leaf = field_path.split("/")[-1] if "/" in field_path else field_path
                    existing_names.add(leaf)

        elif placement == "query":

            request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})
            existing_names.update(request_fmt.get("query_params_required", {}).keys())
            existing_names.update(request_fmt.get("query_params_optional", {}).keys())

        return existing_names

    def _get_all_field_paths_from_schema(self, schema_name: str, prefix: str = "/") -> List[str]:

        import re

        schema = self.types_data.get(schema_name)
        if not schema or schema.get("type") != "OBJECT":
            return []

        fields = []
        all_attrs = {}
        all_attrs.update(schema.get("mandatory_attributes", {}))
        all_attrs.update(schema.get("optional_attributes", {}))

        for field_name, field_type in all_attrs.items():
            field_path = f"{prefix}{field_name}"
            fields.append(field_path)

            if isinstance(field_type, str):
                if field_type.startswith("<<SCHEMA>>"):
                    nested_schema = field_type.replace("<<SCHEMA>>", "")
                    nested_fields = self._get_all_field_paths_from_schema(
                        nested_schema, prefix=f"{field_path}/"
                    )
                    fields.extend(nested_fields)
                elif field_type.startswith("<<LIST>>[<<SCHEMA>>"):
                    match = re.match(r"<<LIST>>\[<<SCHEMA>>(.+?)\]", field_type)
                    if match:
                        element_schema = match.group(1)
                        nested_fields = self._get_all_field_paths_from_schema(
                            element_schema, prefix=f"{field_path}/0/"
                        )
                        fields.extend(nested_fields)

        return fields

    def _add_totally_new_field(self, msg: MessageShell, messages: List[MessageShell],
                               placement: str, blacklist: set) -> Tuple[Optional[str], Optional[str]]:

        import re

        if placement == "body":
            return self._add_new_body_field(msg, blacklist)
        else:
            return self._add_new_query_field(msg, messages, blacklist)

    def _add_new_body_field(self, msg: MessageShell, blacklist: set) -> Tuple[Optional[str], Optional[str]]:

        import re

        candidates = []

        for endpoint, methods in self.request_formats.items():
            for method, fmt in methods.items():
                body_ref = fmt.get("body")
                if body_ref and body_ref.startswith("<<SCHEMA>>"):
                    schema_name = body_ref.replace("<<SCHEMA>>", "")
                    primitives = self._extract_primitive_fields(schema_name, source_method=method.upper(), source_endpoint=endpoint)
                    candidates.extend(primitives)

        for endpoint, methods in self.response_formats.items():
            for method, responses in methods.items():
                for status, resp_data in responses.get("responses", {}).items():
                    body_ref = resp_data.get("body")
                    if body_ref and body_ref.startswith("<<SCHEMA>>"):
                        schema_name = body_ref.replace("<<SCHEMA>>", "")
                        primitives = self._extract_primitive_fields(schema_name, source_method=method.upper(), source_endpoint=endpoint)
                        candidates.extend(primitives)

        valid_candidates = [(full_path, ftype, schema, src_method, src_endpoint)
                          for full_path, ftype, schema, src_method, src_endpoint in candidates if full_path.split("/")[-1] not in blacklist]

        if not valid_candidates:
            return (None, None)

        full_path, field_type, source_schema, source_method, source_endpoint = random.choice(valid_candidates)
        assignee_field = f"request:body:{full_path}"

        value = self._generate_direct_value(field_type, source_schema, field_name=full_path.split("/")[-1],
                                           source_method=source_method, source_endpoint=source_endpoint)

        msg.constraints.append({
            "assignee_field": assignee_field,
            "assign_type": "DIRECT",
            "value": value
        })

        return (assignee_field, value)

    def _extract_primitive_fields(self, schema_name: str, prefix: str = "/",
                                 source_method: str = "", source_endpoint: str = "") -> List[Tuple[str, str, str, str, str]]:

        import re

        schema = self.types_data.get(schema_name)
        if not schema or schema.get("type") != "OBJECT":
            return []

        primitives = []
        all_attrs = {}
        all_attrs.update(schema.get("mandatory_attributes", {}))
        all_attrs.update(schema.get("optional_attributes", {}))

        for field_name, field_type in all_attrs.items():
            if isinstance(field_type, str):

                full_path = f"{prefix}{field_name}"

                if field_type in ["string", "integer", "number", "boolean"]:
                    primitives.append((full_path, field_type, schema_name, source_method, source_endpoint))

                elif field_type.startswith("<<ENUM>>"):
                    primitives.append((full_path, field_type, schema_name, source_method, source_endpoint))

                elif field_type in self.types_data and self.types_data[field_type].get("type") == "ENUM":

                    enum_field_type = f"<<ENUM>>{field_type}"
                    primitives.append((full_path, enum_field_type, field_type, source_method, source_endpoint))

                elif field_type.startswith("<<SCHEMA>>"):
                    nested_schema = field_type.replace("<<SCHEMA>>", "")
                    nested_primitives = self._extract_primitive_fields(nested_schema, prefix=f"{full_path}/",
                                                                       source_method=source_method, source_endpoint=source_endpoint)
                    primitives.extend(nested_primitives)
                elif field_type.startswith("<<LIST>>[<<SCHEMA>>"):
                    match = re.match(r"<<LIST>>\[<<SCHEMA>>(.+?)\]", field_type)
                    if match:
                        element_schema = match.group(1)
                        nested_primitives = self._extract_primitive_fields(element_schema, prefix=f"{prefix}{field_name}/0/",
                                                                           source_method=source_method, source_endpoint=source_endpoint)
                        primitives.extend(nested_primitives)

        return primitives

    def _generate_direct_value(self, field_type: str, source_schema: str, field_name: str = "",
                              source_method: str = "", source_endpoint: str = "") -> any:

        global _CACHED_EXAMPLES_DYNTEST, _CACHED_EXAMPLES_STATIC

        if _CACHED_EXAMPLES_DYNTEST is None:
            try:
                _CACHED_EXAMPLES_DYNTEST = load_json(config.REQUEST_EXAMPLES_DYNTEST_SUCCESS_PATH)
            except:
                _CACHED_EXAMPLES_DYNTEST = {"endpoints": []}

        if _CACHED_EXAMPLES_STATIC is None:
            try:
                _CACHED_EXAMPLES_STATIC = load_json(config.REQUEST_EXAMPLES_PATH)
            except:
                _CACHED_EXAMPLES_STATIC = {"endpoints": []}

        if source_method and source_endpoint and field_name:
            for examples_data in [_CACHED_EXAMPLES_DYNTEST, _CACHED_EXAMPLES_STATIC]:
                for endpoint_obj in examples_data.get("endpoints", []):
                    if endpoint_obj.get("endpoint") == source_endpoint:
                        for method_obj in endpoint_obj.get("methods", []):
                            if method_obj.get("method", "").upper() == source_method.upper():
                                example = method_obj.get("example", {})

                                body = example.get("body", {})
                                if isinstance(body, dict):
                                    value = self._find_value_in_dict(body, field_name)
                                    if value is not None:
                                        return value

                                query = example.get("query", {})
                                if isinstance(query, dict) and field_name in query:
                                    value = query[field_name]
                                    return value

        schema = self.types_data.get(source_schema, {}) if source_schema else {}

        if "enum" in schema and schema["enum"]:
            value = random.choice(schema["enum"])
            return value

        if "pattern" in schema:
            value = _example_for_pattern(schema["pattern"])
            return value

        fmt = schema.get("format")
        if fmt:
            if fmt == "uuid":
                return f"{config.UNIQUENESS_START_MARKER}{_generate_random_id(10)}{config.UNIQUENESS_END_MARKER}"
            elif fmt in ("date-time", "datetime"):
                return "2000-01-01T00:00:00Z"
            elif fmt == "date":
                return "2000-01-01"
            elif fmt == "email":
                return _generate_email()
            elif fmt in ("hostname", "idn-hostname"):
                return config.VALIDATION_SERVER_FQDN
            elif fmt == "ipv4":
                return "127.0.0.1"
            elif fmt == "ipv6":
                return "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
            elif fmt in ("uri", "url"):
                return f"http://{config.VALIDATION_SERVER_HOST}:{config.VALIDATION_SERVER_PORT}"

        if field_name:
            hinted = _pick_string_by_name(field_name)
            if hinted is not None:
                return hinted

        if field_type.startswith("<<ENUM>>"):

            enum_name = field_type.replace("<<ENUM>>", "")
            enum_schema = self.types_data.get(enum_name, {})
            enum_values = enum_schema.get("enum", [])
            if enum_values:
                value = random.choice(enum_values)
                return value
            return "ENUM_VALUE"
        elif field_type == "string":

            return f"string{config.UNIQUENESS_START_MARKER}{_generate_random_id(10)}{config.UNIQUENESS_END_MARKER}"
        elif field_type == "integer":
            return random.randint(1, 1000)
        elif field_type == "number":
            return random.randint(1, 1000)
        elif field_type == "boolean":
            return random.choice([True, False])
        else:
            return "unknown_value"

    def _find_value_in_dict(self, data: Dict, field_name: str) -> Optional[Any]:

        if not isinstance(data, dict):
            return None

        if field_name in data:
            return data[field_name]

        for key, value in data.items():
            if isinstance(value, dict):
                result = self._find_value_in_dict(value, field_name)
                if result is not None:
                    return result
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        result = self._find_value_in_dict(item, field_name)
                        if result is not None:
                            return result

        return None

    def _add_new_query_field(self, msg: MessageShell, messages: List[MessageShell],
                             blacklist: set) -> Tuple[Optional[str], Optional[str]]:

        candidates = []

        for endpoint, methods in self.request_formats.items():
            for method, fmt in methods.items():
                for param_name, param_type in fmt.get("query_params_required", {}).items():
                    if param_name not in blacklist:
                        candidates.append((param_name, param_type, method.upper(), endpoint))
                for param_name, param_type in fmt.get("query_params_optional", {}).items():
                    if param_name not in blacklist:
                        candidates.append((param_name, param_type, method.upper(), endpoint))

        if not candidates:
            return (None, None)

        param_name, param_type, source_method, source_endpoint = random.choice(candidates)
        assignee_field = f"request:query:{param_name}"

        consumer_field_format = f"request:query:{param_name}"
        pc_match = self._find_pc_assignment(consumer_field_format, source_method, source_endpoint)

        if pc_match:

            producer_in_prefix = self._is_producer_in_prefix(pc_match, messages[:msg.message_index])

            if producer_in_prefix:

                producer_value = f"{producer_in_prefix['msg_idx']}:{pc_match['producer_field']}"
                msg.constraints.append({
                    "assignee_field": assignee_field,
                    "assign_type": "REFERENCE",
                    "value": producer_value
                })
                return (assignee_field, producer_value)

        value = self._generate_direct_value(param_type, "", field_name=param_name,
                                           source_method=source_method, source_endpoint=source_endpoint)
        msg.constraints.append({
            "assignee_field": assignee_field,
            "assign_type": "DIRECT",
            "value": value
        })

        return (assignee_field, value)

    def _find_pc_assignment(self, consumer_field: str, consumer_method: str, consumer_endpoint: str) -> Optional[Dict]:

        pc_data = load_json(config.PRODUCER_CONSUMER_ASSIGNMENT_PATH)
        assignments = pc_data.get("assignments", [])

        for assignment in assignments:
            if (assignment.get("consumer_field") == consumer_field and
                assignment.get("consumer_method") == consumer_method and
                assignment.get("consumer_endpoint") == consumer_endpoint):
                return assignment

        return None

    def _is_producer_in_prefix(self, pc_assignment: Dict, prefix_messages: List[MessageShell]) -> Optional[Dict]:

        producer_method = pc_assignment["producer_method"]
        producer_endpoint = pc_assignment["producer_endpoint"]

        for idx, msg in enumerate(prefix_messages):
            if msg.method == producer_method and msg.template_endpoint == producer_endpoint:
                return {"msg_idx": idx, "message": msg}

        return None

    def _add_existing_field_from_prefix(self, msg: MessageShell, messages: List[MessageShell],
                                       placement: str, blacklist: set) -> Tuple[Optional[str], Optional[str]]:

        prefix_messages = messages[:msg.message_index]

        if not prefix_messages:
            return (None, None)

        candidates = []

        for idx, prefix_msg in enumerate(prefix_messages):

            req_fields = self._get_mandatory_fields_for_reference(
                prefix_msg.method, prefix_msg.template_endpoint, "request"
            )
            for field_path in req_fields:
                candidates.append((f"request:{field_path}", idx))

            resp_fields = self._get_mandatory_fields_for_reference(
                prefix_msg.method, prefix_msg.template_endpoint, "response"
            )
            for field_path in resp_fields:
                candidates.append((f"response:{field_path}", idx))

        valid_candidates = []
        for field_path, msg_idx in candidates:

            if placement == "body" and ":body:" not in field_path:
                continue
            if placement == "query" and ":query:" not in field_path:
                continue

            if "/" in field_path:
                leaf = field_path.split("/")[-1]
            else:
                leaf = field_path.split(":")[-1]

            if leaf in blacklist:
                continue

            valid_candidates.append((field_path, msg_idx, leaf))

        if not valid_candidates:
            return (None, None)

        source_field, msg_idx, leaf_name = random.choice(valid_candidates)

        if placement == "body":
            assignee_field = f"request:body:/{leaf_name}"
        else:
            assignee_field = f"request:query:{leaf_name}"

        reference_value = f"{msg_idx}:{source_field}"

        msg.constraints.append({
            "assignee_field": assignee_field,
            "assign_type": "REFERENCE",
            "value": reference_value
        })

        return (assignee_field, reference_value)

    def _get_mandatory_fields_for_reference(self, method: str, endpoint: str, req_or_resp: str) -> List[str]:

        import re

        fields = []

        if req_or_resp == "request":
            request_fmt = self.request_formats.get(endpoint, {}).get(method.lower(), {})

            body_ref = request_fmt.get("body")
            if body_ref and body_ref.startswith("<<SCHEMA>>"):
                schema_name = body_ref.replace("<<SCHEMA>>", "")
                body_fields = extract_mandatory_fields_recursive(self.types_data, schema_name, prefix="/")
                fields.extend([f"body:{field}" for field in body_fields])

            for param_name in request_fmt.get("query_params_required", {}).keys():
                fields.append(f"query:{param_name}")

        elif req_or_resp == "response":
            response_fmt = self.response_formats.get(endpoint, {}).get(method.lower())
            if response_fmt:
                preferred_status = get_preferred_status(method)
                responses = response_fmt.get("responses", {})
                resp_data = responses.get(preferred_status) or next(iter(responses.values()), None)

                if resp_data:
                    body_ref = resp_data.get("body")
                    if body_ref and body_ref.startswith("<<SCHEMA>>"):
                        schema_name = body_ref.replace("<<SCHEMA>>", "")
                        body_fields = extract_mandatory_fields_recursive(self.types_data, schema_name, prefix="/")
                        fields.extend([f"body:{field}" for field in body_fields])

        return fields

    def _compute_modified_endpoint(self, template_endpoint: str, param_to_delete: str) -> Optional[str]:

        template_param = f"{{{param_to_delete}}}"

        if template_param not in template_endpoint:
            return None

        parts = template_endpoint.split('/')
        new_parts = [p for p in parts if p != template_param]

        modified = '/'.join(new_parts)

        if not modified.startswith('/'):
            modified = '/' + modified
        modified = modified.replace('//', '/')

        if modified == '':
            modified = '/'

        return modified

    def _delete_extra_field(self, msg: MessageShell, attr_def: Dict,
                           messages: List[MessageShell]) -> Optional[str]:

        mandatory = self._get_mandatory_fields(msg.method, msg.template_endpoint)

        valid_endpoint_params = []
        for param in mandatory.get("endpoint", []):
            modified_endpoint = self._compute_modified_endpoint(msg.template_endpoint, param)
            if modified_endpoint:

                if (msg.method.upper(), modified_endpoint) in self.defined_operations:
                    continue
            valid_endpoint_params.append(param)

        field_to_delete = None
        delete_from = None

        if msg.method.upper() in ["POST", "PUT"]:

            if mandatory["body"]:
                field_to_delete = random.choice(mandatory["body"])
                delete_from = "body"
            elif mandatory["query"]:
                field_to_delete = random.choice(mandatory["query"])
                delete_from = "query"
            elif valid_endpoint_params:
                field_to_delete = random.choice(valid_endpoint_params)
                delete_from = "endpoint"
        elif msg.method.upper() == "GET":

            if mandatory["query"]:
                field_to_delete = random.choice(mandatory["query"])
                delete_from = "query"
            elif valid_endpoint_params:
                field_to_delete = random.choice(valid_endpoint_params)
                delete_from = "endpoint"
        else:
            if valid_endpoint_params:
                field_to_delete = random.choice(valid_endpoint_params)
                delete_from = "endpoint"

        if not field_to_delete:
            return None

        if delete_from == "body":
            field_path = f"request:body:/{field_to_delete}"
        elif delete_from == "query":
            field_path = f"request:query:{field_to_delete}"
        else:
            field_path = f"request:endpoint:{field_to_delete}"

        msg.constraints.append({
            "assignee_field": field_path,
            "assign_type": "DELETE",
            "value": None
        })

        return field_path

    def _manipulate_prodcon(self, msg: MessageShell, attr_def: Dict,
                           messages: List[MessageShell]) -> Tuple[Optional[str], Optional[str]]:

        import re

        alterable = [c for c in msg.constraints if c["assign_type"] == "REFERENCE_PC"]

        if not alterable:
            return (None, None)

        constraint_indices = list(range(len(alterable)))
        random.shuffle(constraint_indices)

        for idx in constraint_indices:
            constraint = alterable[idx]

            try:
                original_value = constraint["value"]
                parts = original_value.split(":", 3)
                if len(parts) != 4:
                    continue

                orig_msg_idx = int(parts[0])
                orig_req_resp = parts[1]
                orig_location = parts[2]
                orig_field = parts[3]

                original_msg = messages[orig_msg_idx]
                original_triple = (original_msg.method, original_msg.template_endpoint, orig_field)
            except (ValueError, IndexError, KeyError) as e:
                continue

            dest_field_type = self._get_field_type(msg, constraint["assignee_field"])
            if not dest_field_type:
                continue

            assignee_leaf = constraint["assignee_field"].split("/")[-1] if "/" in constraint["assignee_field"] else constraint["assignee_field"].split(":")[-1]

            original_leaf = orig_field.split("/")[-1] if "/" in orig_field else orig_field.split(":")[-1]

            excluded_names = {assignee_leaf, original_leaf}

            take_from_revar = attr_def.get("take_from")

            if take_from_revar:

                current_revar = self._find_revar_for_message(msg, messages)
                if not current_revar:
                    continue

                pattern = self.expander.property_def.get("pattern", "")
                pattern_revars = [s.strip() for s in pattern.split(";")]

                if (take_from_revar not in pattern_revars or
                    current_revar not in pattern_revars):
                    continue

                take_from_idx = pattern_revars.index(take_from_revar)
                current_idx = pattern_revars.index(current_revar)

                if take_from_idx >= current_idx:
                    continue

                candidate_messages = [m for m in messages if take_from_revar in m.source_re_var]
                if not candidate_messages:
                    continue
            else:
                candidate_messages = messages[0:msg.message_index]

            filtered = [m for m in candidate_messages
                       if (m.method, m.template_endpoint) != (original_msg.method, original_msg.template_endpoint)]

            if not filtered:
                continue

            random.shuffle(filtered)

            for picked_msg in filtered:

                fields_with_types = self._collect_available_fields_with_types(picked_msg)
                if not fields_with_types:
                    continue

                compatible_fields = [
                    (req_resp, location, field_path)
                    for req_resp, location, field_path, field_type in fields_with_types
                    if self._types_compatible(dest_field_type, field_type) and
                       not any(excluded_name in field_path for excluded_name in excluded_names)
                ]

                if not compatible_fields:
                    continue

                req_resp, location, field_path = random.choice(compatible_fields)
                new_triple = (picked_msg.method, picked_msg.template_endpoint, field_path)

                if new_triple == original_triple:
                    continue

                new_value = f"{picked_msg.message_index}:{req_resp}:{location}:{field_path}"
                constraint["assign_type"] = "REFERENCE"
                constraint["value"] = new_value


                return (constraint["assignee_field"], new_value)

        return (None, None)

    def _find_revar_for_message(self, msg: MessageShell, messages: List[MessageShell]) -> Optional[str]:

        for revar_name in self.expander.re_var_definitions.keys():
            if revar_name in msg.source_re_var:
                return revar_name
        return None

    def _get_field_type(self, msg: MessageShell, field_path: str) -> Optional[str]:

        import re

        actual_field_path = field_path
        location = None

        if field_path.startswith("request:"):

            parts = field_path.split(":", 2)
            if len(parts) == 3:
                location = parts[1]
                actual_field_path = parts[2]

        request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})

        if not request_fmt:
            return None

        if actual_field_path.startswith("/") or location == "body":
            body_schema_ref = request_fmt.get("body")
            if not body_schema_ref or not body_schema_ref.startswith("<<SCHEMA>>"):
                return None

            schema_name = body_schema_ref.replace("<<SCHEMA>>", "")

            path_parts = [p for p in actual_field_path.split("/") if p and not p.isdigit()]

            return self._get_type_from_schema(schema_name, path_parts)
        else:

            if location == "query" or not location:
                field_type = request_fmt.get("query_params_required", {}).get(actual_field_path)
                if field_type:
                    return field_type

                field_type = request_fmt.get("query_params_optional", {}).get(actual_field_path)
                if field_type:
                    return field_type

            if location == "header" or not location:

                field_type = request_fmt.get("headers_required", {}).get(actual_field_path)
                if field_type:
                    return field_type

                field_type = request_fmt.get("headers_optional", {}).get(actual_field_path)
                if field_type:
                    return field_type

            if location == "endpoint" or not location:

                field_type = request_fmt.get("path_params", {}).get(actual_field_path)
                if field_type:
                    return field_type

            return None

    def _get_type_from_schema(self, schema_name: str, path_parts: List[str]) -> Optional[str]:

        import re

        if not path_parts:
            return f"<<SCHEMA>>{schema_name}"

        schema = self.types_data.get(schema_name)
        if not schema or schema.get("type") != "OBJECT":
            return None

        field_name = path_parts[0]
        remaining_path = path_parts[1:]

        field_type = schema.get("mandatory_attributes", {}).get(field_name)
        if not field_type:
            field_type = schema.get("optional_attributes", {}).get(field_name)

        if not field_type and len(path_parts) >= 2:
            return self._get_type_from_schema(schema_name, path_parts[1:])

        if not field_type:
            return None

        if not remaining_path:
            return field_type

        if isinstance(field_type, str):
            if field_type.startswith("<<SCHEMA>>"):
                nested_schema = field_type.replace("<<SCHEMA>>", "")
                return self._get_type_from_schema(nested_schema, remaining_path)
            elif field_type.startswith("<<LIST>>[<<SCHEMA>>"):
                match = re.match(r"<<LIST>>\[<<SCHEMA>>(.+?)\]", field_type)
                if match:
                    element_schema = match.group(1)
                    return self._get_type_from_schema(element_schema, remaining_path)

        return None

    def _get_field_type_from_message(self, msg: MessageShell, req_resp: str, location: str, field_path: str) -> Optional[str]:

        import re

        if location == "body":
            if req_resp == "request":
                request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})
                body_schema_ref = request_fmt.get("body")
                if body_schema_ref and body_schema_ref.startswith("<<SCHEMA>>"):
                    schema_name = body_schema_ref.replace("<<SCHEMA>>", "")
                    path_parts = [p for p in field_path.split("/") if p and not p.isdigit()]
                    return self._get_type_from_schema(schema_name, path_parts)
            elif req_resp == "response":
                response_fmt = self.response_formats.get(msg.template_endpoint, {}).get(msg.method.lower())
                if response_fmt:
                    preferred_status = get_preferred_status(msg.method)
                    responses = response_fmt.get("responses", {})
                    resp_data = responses.get(preferred_status) or next(iter(responses.values()), None)
                    if resp_data:
                        body_schema_ref = resp_data.get("body")
                        if body_schema_ref and body_schema_ref.startswith("<<SCHEMA>>"):
                            schema_name = body_schema_ref.replace("<<SCHEMA>>", "")
                            path_parts = [p for p in field_path.split("/") if p and not p.isdigit()]
                            return self._get_type_from_schema(schema_name, path_parts)
        elif location in ["query", "header", "endpoint"]:

            request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})
            if location == "query":
                return request_fmt.get("query_params_required", {}).get(field_path) or \
                       request_fmt.get("query_params_optional", {}).get(field_path)
            elif location == "header":
                return request_fmt.get("headers_required", {}).get(field_path) or \
                       request_fmt.get("headers_optional", {}).get(field_path)
            elif location == "endpoint":
                return request_fmt.get("path_params", {}).get(field_path)

        return None

    def _types_compatible(self, dest_type: str, source_type: str) -> bool:

        if dest_type == source_type:
            return True

        primitives = {"string", "integer", "number", "boolean"}

        if dest_type in primitives and source_type in primitives:
            return True

        return False

    def _collect_available_fields_with_types(self, msg: MessageShell) -> List[Tuple[str, str, str, str]]:

        fields = []

        request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})

        for field, field_type in request_fmt.get("query_params_required", {}).items():
            fields.append(("request", "query", field, field_type))

        if request_fmt.get("body") and request_fmt["body"].startswith("<<SCHEMA>>"):
            schema_name = request_fmt["body"].replace("<<SCHEMA>>", "")
            body_fields_with_types = self._extract_mandatory_fields_with_types(schema_name, prefix="/")
            for field_path, field_type in body_fields_with_types:
                fields.append(("request", "body", field_path, field_type))

        for field, field_type in request_fmt.get("path_params", {}).items():
            fields.append(("request", "endpoint", field, field_type))

        for field, field_type in request_fmt.get("headers_required", {}).items():
            fields.append(("request", "header", field, field_type))

        if msg.method.upper() != "DELETE" and self.response_formats:
            response_fmt = self.response_formats.get(msg.template_endpoint, {}).get(msg.method.lower())

            if response_fmt:
                preferred_status = get_preferred_status(msg.method)
                responses = response_fmt.get("responses", {})

                if preferred_status in responses:
                    resp_data = responses[preferred_status]
                elif len(responses) > 0:
                    resp_data = next(iter(responses.values()))
                else:
                    resp_data = None

                if resp_data:

                    if resp_data.get("body") and resp_data["body"].startswith("<<SCHEMA>>"):
                        schema_name = resp_data["body"].replace("<<SCHEMA>>", "")
                        body_fields_with_types = self._extract_mandatory_fields_with_types(schema_name, prefix="/")
                        for field_path, field_type in body_fields_with_types:
                            fields.append(("response", "body", field_path, field_type))

                    for header_name, header_type in resp_data.get("headers", {}).items():
                        fields.append(("response", "header", header_name, header_type))

        return fields

    def _extract_mandatory_fields_with_types(self, schema_name: str, prefix: str = "/") -> List[Tuple[str, str]]:

        import re

        schema = self.types_data.get(schema_name)
        if not schema or schema.get("type") != "OBJECT":
            return []

        mandatory_attrs = schema.get("mandatory_attributes", {})
        fields = []

        for field_name, field_type in mandatory_attrs.items():
            field_path = f"{prefix}{field_name}"
            fields.append((field_path, field_type))

            if isinstance(field_type, str):

                if field_type.startswith("<<SCHEMA>>"):
                    nested_schema = field_type.replace("<<SCHEMA>>", "")
                    nested_fields = self._extract_mandatory_fields_with_types(
                        nested_schema, prefix=f"{field_path}/"
                    )
                    fields.extend(nested_fields)

                elif field_type.startswith("<<LIST>>[<<SCHEMA>>"):
                    match = re.match(r"<<LIST>>\[<<SCHEMA>>(.+?)\]", field_type)
                    if match:
                        element_schema = match.group(1)
                        nested_fields = self._extract_mandatory_fields_with_types(
                            element_schema, prefix=f"{field_path}/0/"
                        )
                        fields.extend(nested_fields)

        return fields

    def _collect_available_fields(self, msg: MessageShell) -> List[Tuple[str, str, str]]:

        fields = []

        request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})

        for field in request_fmt.get("query_params_required", {}).keys():
            fields.append(("request", "query", field))

        if request_fmt.get("body") and request_fmt["body"].startswith("<<SCHEMA>>"):
            schema_name = request_fmt["body"].replace("<<SCHEMA>>", "")
            body_fields = extract_mandatory_fields_recursive(self.types_data, schema_name, prefix="/")
            for field_path in body_fields:
                fields.append(("request", "body", field_path))

        for field in request_fmt.get("path_params", {}).keys():
            fields.append(("request", "endpoint", field))

        for field in request_fmt.get("headers_required", {}).keys():
            fields.append(("request", "header", field))

        if msg.method.upper() != "DELETE" and self.response_formats:
            response_fmt = self.response_formats.get(msg.template_endpoint, {}).get(msg.method.lower())

            if response_fmt:
                preferred_status = get_preferred_status(msg.method)
                responses = response_fmt.get("responses", {})

                if preferred_status in responses:
                    resp_data = responses[preferred_status]
                elif len(responses) > 0:
                    resp_data = next(iter(responses.values()))
                else:
                    resp_data = None

                if resp_data:

                    if resp_data.get("body") and resp_data["body"].startswith("<<SCHEMA>>"):
                        schema_name = resp_data["body"].replace("<<SCHEMA>>", "")
                        body_fields = extract_mandatory_fields_recursive(self.types_data, schema_name, prefix="/")
                        for field_path in body_fields:
                            fields.append(("response", "body", field_path))

                    for header_name in resp_data.get("headers", {}).keys():
                        fields.append(("response", "header", header_name))

        return fields

    def _set_invalid(self, msg: MessageShell, attr_def: Dict, messages: List[MessageShell]) -> Tuple[Optional[str], Optional[Any]]:

        field_path = attr_def.get("field_path")
        field_type = attr_def.get("field_type", "string")

        if not field_path:

            random_field = self._pick_random_field_from_format(msg)
            if not random_field:
                return (None, None)
            field_path = random_field["path"]
            field_type = random_field.get("type", "string")

        invalid_value = self._generate_invalid_value(field_type, msg, field_path)

        msg.constraints.append({
            "assignee_field": field_path,
            "assign_type": "DIRECT",
            "value": invalid_value
        })

        return (field_path, invalid_value)

    def _convert_request_to_response_field(self, request_field: str) -> Optional[str]:

        parts = request_field.split(":", 2)
        if len(parts) != 3:
            return None

        req_resp, location, path = parts

        if req_resp == "request" and location == "body":
            return f"body:{path}"

        return None

    def _generate_invalid_value(self, field_type: str, msg: MessageShell = None, field_path: str = None) -> any:

        if msg and field_path:
            enum_invalid = self._try_enum_invalid_value(msg, field_path, field_type)
            if enum_invalid is not None:
                return enum_invalid

        if field_type in ["integer", "number"]:
            return random.choice([
                "not_a_number",
                "NaN",
                "null",
                [],
                {},
                -999999,
                3.14159,
            ])
        elif field_type == "string":

            if self.enum_value_pool:
                chosen = random.choice(list(self.enum_value_pool))
                return chosen
            else:

                return random.choice([
                    123,
                    True,
                    [],
                    {},
                    "",
                    "x" * 10000,
                ])
        elif field_type == "boolean":
            return random.choice([
                "true",
                "false",
                1,
                0,
                "yes",
                "no",
            ])
        elif field_type == "array":
            return random.choice([
                "not_an_array",
                123,
                {},
                None,
            ])
        elif field_type == "object":
            return random.choice([
                "not_an_object",
                [],
                123,
                "null",
            ])
        else:

            return "INVALID_VALUE_TYPE_MISMATCH"

    def _try_enum_invalid_value(self, msg: MessageShell, field_path: str, field_type: str) -> Optional[Any]:

        import re

        normalized_path = field_path
        if normalized_path.startswith("request:"):
            normalized_path = normalized_path[len("request:"):]

        enum_entry = None
        for entry in self.enum_fields:
            if (entry["endpoint"] == msg.template_endpoint and
                entry["method"].upper() == msg.method.upper()):
                enum_entry = entry
                break

        if not enum_entry:
            return None

        if normalized_path not in enum_entry.get("request_enum_fields", []):
            return None

        location = normalized_path.split(":")[0]

        if location in ["query", "header", "endpoint"]:

            request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})

            if location == "query":
                field_name = normalized_path.split(":")[-1]
                query_params = request_fmt.get("query_params", {})
                query_params_required = request_fmt.get("query_params_required", {})
                query_params_optional = request_fmt.get("query_params_optional", {})
                field_def = query_params.get(field_name) or query_params_required.get(field_name) or query_params_optional.get(field_name)
            elif location == "endpoint":
                field_name = normalized_path.split("/")[-1]
                path_params = request_fmt.get("path_params", {})
                field_def = path_params.get(field_name)
            elif location == "header":
                field_name = normalized_path.split(":")[-1]
                header_params = request_fmt.get("headers", {})
                header_params_required = request_fmt.get("headers_required", {})
                field_def = header_params.get(field_name) or header_params_required.get(field_name)
            else:
                field_def = None

            if field_def and isinstance(field_def, dict):
                enum_type_ref = field_def.get("type")
            else:
                enum_type_ref = None

        elif location == "body":

            field_json_path = normalized_path[len("body:"):]
            path_parts = [p for p in field_json_path.split("/") if p and not p.isdigit()]

            request_fmt = self.request_formats.get(msg.template_endpoint, {}).get(msg.method.lower(), {})
            body_schema_ref = request_fmt.get("body")

            if body_schema_ref and body_schema_ref.startswith("<<SCHEMA>>"):
                schema_name = body_schema_ref.replace("<<SCHEMA>>", "")
                enum_type_ref = self._get_type_from_schema(schema_name, path_parts)
            else:
                enum_type_ref = None
        else:
            enum_type_ref = None

        if not enum_type_ref:
            return None

        enum_type_name = enum_type_ref
        if enum_type_ref.startswith("<<SCHEMA>>") or enum_type_ref.startswith("<<ENUM>>"):
            enum_type_name = re.sub(r'^<<(SCHEMA|ENUM)>>', '', enum_type_ref)

        enum_def = self.types_data.get(enum_type_name)
        if not enum_def or enum_def.get("type") != "ENUM":
            return None

        valid_values = set(enum_def.get("enum", []))
        value_type = enum_def.get("value_type", "string")

        if not valid_values:
            return None

        invalid_candidates = [v for v in self.enum_value_pool if v not in valid_values]

        if invalid_candidates:
            chosen = random.choice(invalid_candidates)
            return chosen
        else:

            if self.enum_value_pool:
                fallback = random.choice(list(self.enum_value_pool))
            else:
                fallback = f"INVALID_ENUM_{random.randint(1000, 9999)}"
            return fallback

    def _pick_random_field_from_format(self, msg: MessageShell) -> Optional[Dict]:

        method_lower = msg.method.lower()

        for endpoint_path, methods in self.request_formats.items():
            if endpoint_path == msg.template_endpoint and method_lower in methods:
                format_info = methods[method_lower]

                available_fields = []

                if msg.method.upper() in ["POST", "PUT", "PATCH"]:
                    body_ref = format_info.get("body")
                    if body_ref and body_ref.startswith("<<SCHEMA>>"):
                        schema_name = body_ref.replace("<<SCHEMA>>", "")

                        primitives = self._extract_primitive_fields(schema_name, prefix="/",
                                                                    source_method=msg.method,
                                                                    source_endpoint=msg.template_endpoint)
                        for full_path, field_type, _, _, _ in primitives:
                            available_fields.append({
                                "path": f"request:body:{full_path}",
                                "type": field_type
                            })

                query_params = format_info.get("query_params", {})
                query_params_required = format_info.get("query_params_required", {})
                query_params_optional = format_info.get("query_params_optional", {})
                all_query = {**query_params, **query_params_required, **query_params_optional}
                for field_name, field_info in all_query.items():
                    available_fields.append({
                        "path": f"request:query:{field_name}",
                        "type": field_info.get("type", "string") if isinstance(field_info, dict) else "string"
                    })

                path_params = format_info.get("path_params", {})
                for field_name, field_info in path_params.items():
                    available_fields.append({
                        "path": f"request:endpoint:/{field_name}",
                        "type": field_info.get("type", "string") if isinstance(field_info, dict) else "string"
                    })

                if available_fields:
                    return random.choice(available_fields)

        return None

    def _set_constraint(self, msg: MessageShell, attr_def: Dict, messages: List[MessageShell]) -> bool:

        constraints = attr_def.get("constraints", [])

        for constraint in constraints:
            msg.constraints.append(copy.deepcopy(constraint))

        return True

    def _apply_vulnerability_constraint(self, msg: MessageShell, attr_type: str, metadata: Dict) -> bool:

        if not VOAPI2_AVAILABLE:
            return False

        vuln_type_map = {
            "CHECK_SSRF": "ssrf",
            "CHECK_XSS": "xss",
            "CHECK_SQLI": "sqli",
            "CHECK_PATH_TRAVERSAL": "path_traversal",
            "CHECK_COMMAND_INJECTION": "command_injection",
            "CHECK_UPLOAD": "unrestricted_upload"
        }

        vuln_type = vuln_type_map.get(attr_type)
        if not vuln_type:
            return False

        constraint, param_info = voapi2.set_constraint_for_vuln_type(
            vuln_type,
            msg.method,
            msg.template_endpoint,
            can_pick_from_optional=True
        )

        if constraint is None:
            return False

        msg.constraints.append(constraint)

        if "vuln_param_info" not in metadata:
            metadata["vuln_param_info"] = {}
        metadata["vuln_param_info"][msg.message_index] = param_info
        metadata["vuln_type"] = vuln_type


        return True

    def _resolve_prefix_till_now(self, msg: MessageShell, messages: List[MessageShell]):

        prefix_msgs = messages[:msg.message_index]

        if not prefix_msgs:
            return

        access_seq = self._retrieve_access_sequence(msg.method, msg.template_endpoint)

        if not access_seq or not access_seq.get("sequence"):
            return

        enriched_prefix = [{
            "method": m.method,
            "endpoint": m.template_endpoint,
            "acting_sender": m.acting_sender,
            "message_index": m.message_index
        } for m in prefix_msgs]

        access_sequence = access_seq["sequence"]
        n_prefix = len(enriched_prefix)
        n_access = len(access_sequence)

        dp = [[None for _ in range(n_access + 1)] for _ in range(n_prefix + 1)]
        dp[0][0] = (0, [])

        for i in range(n_prefix + 1):
            for j in range(n_access + 1):
                if dp[i][j] is None:
                    continue

                match_len, matched = dp[i][j]

                if i < n_prefix and j < n_access:
                    p_msg = enriched_prefix[i]
                    a_msg = access_sequence[j]

                    if (p_msg["method"] == a_msg.get("method") and
                        p_msg["endpoint"] == a_msg.get("endpoint")):

                        sender_match = (p_msg["acting_sender"] == a_msg.get("sender", ""))
                        score_boost = 1.0 if sender_match else 0.5
                        new_len = match_len + score_boost
                        new_matched = matched + [(i, j)]

                        if dp[i+1][j+1] is None or dp[i+1][j+1][0] < new_len:
                            dp[i+1][j+1] = (new_len, new_matched)

                if i < n_prefix:
                    if dp[i+1][j] is None or dp[i+1][j][0] < match_len:
                        dp[i+1][j] = (match_len, matched)

                if j < n_access:
                    if dp[i][j+1] is None or dp[i][j+1][0] < match_len:
                        dp[i][j+1] = (match_len, matched)

        best_match = (0, [])
        for j in range(n_access + 1):
            if dp[n_prefix][j] and dp[n_prefix][j][0] > best_match[0]:
                best_match = dp[n_prefix][j]

        if best_match[1] and access_seq.get("constraints"):
            matched_indices = {j: i for i, j in best_match[1]}

            for constraint in access_seq["constraints"]:
                new_constraint = copy.deepcopy(constraint)

                value = new_constraint.get("value", "")
                if isinstance(value, str) and ":" in value:
                    parts = value.split(":", 1)
                    if parts[0].isdigit():
                        old_index = int(parts[0])
                        if old_index in matched_indices:
                            prefix_idx = matched_indices[old_index]
                            actual_msg_idx = enriched_prefix[prefix_idx]["message_index"]
                            new_constraint["value"] = f"{actual_msg_idx}:{parts[1]}"

                msg.constraints.append(new_constraint)

    def _resolve_access_seq_revar(self, msg: MessageShell, revar_name: str,
                                  messages: List[MessageShell]):

        revar_messages = [m for m in messages if revar_name in m.source_re_var]

        if not revar_messages:
            return

        re_var_definitions = self.dsl_doc.get("re_var_definitions", {})
        revar_def = re_var_definitions.get(revar_name, {})

        if revar_def.get("type") != "VALID_ACCESS_SEQ":
            return

        target_msg_name = revar_def.get("target_msg_name")
        if not target_msg_name:
            return

        access_seq = self._retrieve_access_sequence(msg.method, msg.template_endpoint)

        if not access_seq or not access_seq.get("constraints"):
            return

        for constraint in access_seq["constraints"]:
            new_constraint = copy.deepcopy(constraint)

            value = new_constraint.get("value", "")
            if isinstance(value, str) and ":" in value:
                parts = value.split(":", 1)
                if parts[0].isdigit():
                    old_index = int(parts[0])
                    if 0 <= old_index < len(revar_messages):
                        actual_msg = revar_messages[old_index]
                        new_constraint["value"] = f"{actual_msg.message_index}:{parts[1]}"

            msg.constraints.append(new_constraint)

    def _enforce_pc_for_message(self, msg: MessageShell, messages: List[MessageShell]):

        assignments = self.pc_assignments.get("assignments", [])

        access_seq_ref = getattr(msg, 'access_seq_reference', None)
        search_scope = messages

        if access_seq_ref:

            search_scope = [m for m in messages if access_seq_ref in getattr(m, 'source_re_var', [])]

        for assignment in assignments:
            if (assignment["consumer_method"] == msg.method and
                assignment["consumer_endpoint"] == msg.template_endpoint):

                if not assignment.get("is_mandatory", False):
                    continue

                consumer_field = assignment["consumer_field"]
                producer_method = assignment["producer_method"]
                producer_endpoint = assignment["producer_endpoint"]
                producer_field = assignment["producer_field"]

                if access_seq_ref:

                    for candidate_msg in search_scope:
                        if (candidate_msg.method == producer_method and
                            candidate_msg.template_endpoint == producer_endpoint):
                            msg.constraints.append({
                                "assignee_field": consumer_field,
                                "assign_type": "REFERENCE_PC",
                                "value": f"{candidate_msg.message_index}:{producer_field}"
                            })
                            break
                else:

                    for prev_idx in range(msg.message_index - 1, -1, -1):
                        prev_msg = messages[prev_idx]
                        if (prev_msg.method == producer_method and
                            prev_msg.template_endpoint == producer_endpoint):

                            msg.constraints.append({
                                "assignee_field": consumer_field,
                                "assign_type": "REFERENCE_PC",
                                "value": f"{prev_idx}:{producer_field}"
                            })
                            break

    def _resolve_revar_references(self, messages: List[MessageShell]) -> bool:

        for msg in messages:
            for constraint in msg.constraints:
                value = constraint.get("value")

                if not isinstance(value, str):
                    continue

                if value.startswith("RE_VAR_"):
                    parts = value.split(":", 1)
                    if len(parts) == 2:
                        revar_name = parts[0]
                        field_ref = parts[1]

                        msg_idx = self._find_revar_message_index(revar_name, messages)

                        if msg_idx is None:
                            log_validation_error(f"Cannot resolve RE_VAR reference: {value}")
                            return False

                        constraint["value"] = f"{msg_idx}:{field_ref}"

        return True

    def _find_revar_message_index(self, revar_name: str,
                                  messages: List[MessageShell]) -> Optional[int]:

        for msg in messages:
            if revar_name in msg.source_re_var:
                return msg.message_index
        return None

    def _retrieve_access_sequence(self, method: str, endpoint: str) -> List[Dict]:

        access_sequences = load_json(config.INFERRED_ACCESS_SEQUENCES_PATH)

        for operation in access_sequences.get("operations", []):
            if (operation["method"].lower() == method.lower() and
                operation["endpoint"] == endpoint):
                return operation.get("access_sequence", [])
        return []

    def _get_mandatory_fields(self, method: str, endpoint: str) -> Dict[str, List[str]]:

        method_lower = method.lower()

        for endpoint_path, methods in self.request_formats.items():
            if endpoint_path == endpoint and method_lower in methods:
                format_info = methods[method_lower]

                mandatory = {
                    "body": [],
                    "query": list(format_info.get("query_params_required", {}).keys()),
                    "endpoint": list(format_info.get("path_params", {}).keys())
                }

                return mandatory

        return {"body": [], "query": [], "endpoint": []}

def generate_sequence_from_property(property_def: Dict[str, Any],
                                   global_settings: Dict[str, Any],
                                   authorization_info: Dict[str, Any],
                                   user_set_1: List[str],
                                   user_set_2: List[str],
                                   horizontal_mapping: Dict[str, str],
                                   prefix_signatures: List[Tuple[str, str, str]]) -> Optional[Tuple[List[Dict], List[MessageShell], Dict]]:

    property_id = property_def.get("property_id", "UNKNOWN")

    try:

        expander = DSLExpander(property_def, global_settings, authorization_info)
        pattern = property_def.get("pattern", "")

        messages = expander.expand_pattern(pattern)

        if not messages:
            return None


        sender_assigner = SenderAssigner(authorization_info, user_set_1, user_set_2, horizontal_mapping)

        re_var_definitions = property_def.get("re_definitions", property_def.get("re_vars", {}))
        if not sender_assigner.assign_senders(messages, re_var_definitions):
            return None


        constraint_resolver = ConstraintResolver(expander, authorization_info, prefix_signatures)

        metadata = constraint_resolver.resolve_constraints(messages)
        if metadata is None:
            return None


        if not constraint_resolver.finalize_senders(messages, horizontal_mapping,
                                                   authorization_info, user_set_1, user_set_2):
            return None


        meta_info_sequence = [msg.to_meta_info() for msg in messages]


        for msg in meta_info_sequence:
            msg["endpoint"] = msg["template_endpoint"]

        prefix_used = [False] * len(prefix_signatures)
        annotate_prefix_in_access_sequence(meta_info_sequence, prefix_signatures, prefix_used)

        for msg in meta_info_sequence:
            del msg["endpoint"]

        for msg in meta_info_sequence:
            if msg.get("target_message", False):
                msg["map_to_prefix_index"] = -1


        for msg_meta in meta_info_sequence:
            msg_meta["target_vulnerability"] = property_id

        return (meta_info_sequence, messages, metadata)

    except Exception as e:
        log_validation_error(f"Exception during generation for {property_id}: {str(e)}")
        return None

def _match_status_code(actual: int, expected: Union[int, str]) -> bool:

    if actual is None:
        return False

    if isinstance(expected, int):
        return actual == expected

    if isinstance(expected, str):

        if expected == "2XX":
            return 200 <= actual <= 299
        elif expected == "3XX":
            return 300 <= actual <= 399
        elif expected == "4XX":
            return 400 <= actual <= 499
        elif expected == "5XX":
            return 500 <= actual <= 599
        else:

            try:
                return actual == int(expected)
            except ValueError:
                return False

    return False

def validate_resp(property_id: str, messages: List[MessageShell],
                 responses: List[Dict]) -> List[Dict]:

    failures = []

    for i, (msg, response) in enumerate(zip(messages, responses)):

        status_code = response.get("status") or response.get("status_code")
        if status_code and status_code >= 500:
            failure = {
                "message_index": i,
                "failure_type": "500_STATUS_CODE",
                "expected": "< 500",
                "actual": status_code
            }
            failures.append(failure)
            log_resp_validation(property_id, i, "500_STATUS_CODE",
                              f"Status code: {status_code}")

        resp = getattr(msg, 'resp', None)
        if resp:

            expected_status = resp.get("status_code")
            if expected_status:
                status_match = _match_status_code(status_code, expected_status)
                if not status_match:
                    failure = {
                        "message_index": i,
                        "failure_type": "PROPERTY_VIOLATION",
                        "field": "status_code",
                        "expected": expected_status,
                        "actual": status_code
                    }
                    failures.append(failure)
                    log_resp_validation(property_id, i, "PROPERTY_VIOLATION",
                                      f"Status code mismatch: expected {expected_status}, got {status_code}")

            for field, expected_value in resp.items():
                if field == "status_code":
                    continue

                field_parts = field.split(":", 1)
                if len(field_parts) != 2:
                    continue

                location, path = field_parts
                response_data = None

                if location == "body":
                    response_data = response.get("body", {})
                elif location == "header":
                    response_data = response.get("headers", {})
                else:
                    continue

                actual_value = _get_field_value(response_data, path)

                if expected_value == "PRESENT":
                    if actual_value is None:
                        failure = {
                            "message_index": i,
                            "failure_type": "PROPERTY_VIOLATION",
                            "field": field,
                            "expected": "PRESENT",
                            "actual": "NOT_PRESENT"
                        }
                        failures.append(failure)
                        log_resp_validation(property_id, i, "PROPERTY_VIOLATION",
                                          f"Field {field} expected to be present but not found")

                elif expected_value == "NOT_PRESENT":
                    if actual_value is not None:
                        failure = {
                            "message_index": i,
                            "failure_type": "PROPERTY_VIOLATION",
                            "field": field,
                            "expected": "NOT_PRESENT",
                            "actual": "PRESENT"
                        }
                        failures.append(failure)
                        log_resp_validation(property_id, i, "PROPERTY_VIOLATION",
                                          f"Field {field} expected to be absent but found: {actual_value}")

                else:

                    if actual_value != expected_value:
                        failure = {
                            "message_index": i,
                            "failure_type": "PROPERTY_VIOLATION",
                            "field": field,
                            "expected": expected_value,
                            "actual": actual_value
                        }
                        failures.append(failure)
                        log_resp_validation(property_id, i, "PROPERTY_VIOLATION",
                                          f"Field {field} mismatch: expected {expected_value}, got {actual_value}")

    return failures

def _get_field_value(data: any, path: str) -> any:

    if not path or path == "/":
        return data

    path = re.sub(r'/\[(\d+)\]', r'/\1', path)

    parts = path.lstrip('/').split('/')

    current = data
    for part in parts:
        if current is None:
            return None

        if isinstance(current, list):
            try:
                index = int(part)
                if 0 <= index < len(current):
                    current = current[index]
                else:
                    return None
            except (ValueError, IndexError):
                return None

        elif isinstance(current, dict):
            current = current.get(part)
        else:
            return None

    return current

def extract_response_path(request_field_path: str) -> str:

    parts = request_field_path.split(":", 1)
    if len(parts) >= 2 and parts[0] == "request":

        return parts[1]
    return request_field_path

def field_exists_at_path(response: Dict, path: str) -> bool:

    if ":" not in path:
        return False

    location, json_path = path.split(":", 1)

    if location == "body":
        data = response.get("body", {})
    elif location == "header":
        data = response.get("headers", {})
    else:
        return False

    value = _get_field_value(data, json_path)
    return value is not None

def validate_attr_based(property_id: str, messages: List[MessageShell],
                       responses: List[Dict], metadata: Dict) -> Tuple[bool, List[str]]:

    flag_sequence = False
    reasons = []

    for i, (msg, response) in enumerate(zip(messages, responses)):
        status = response.get("status_code") or response.get("status")
        attr_def = getattr(msg, 'attr_def', {})
        attr_type = attr_def.get("attr_type")


        if status and status >= 500:
            flag_sequence = True
            reasons.append("5XX_DETECTED")
            metadata["5XX_detected"] = True
            return (flag_sequence, reasons)

        if attr_type == "VALID_MSG_ATTR" or not attr_type:
            continue

        body = response.get("body", {})

        if attr_type == "ADD_EXTRA_FIELD" and status and is_response_success(status, body):

            if metadata.get("field_added"):
                added_field = metadata["field_added"]["field"]

                response_path = extract_response_path(added_field)
                exists = field_exists_at_path(response, response_path)
                if exists:
                    flag_sequence = True
                    reasons.append("ADD_FIELD_LEAK")

        elif attr_type == "DELETE_EXTRA_FIELD" and status and is_response_success(status, body):

            msg_constraints = getattr(msg, 'constraints', [])
            has_delete_constraint = any(
                c.get("assign_type") == "DELETE" for c in msg_constraints
            )
            if has_delete_constraint:
                flag_sequence = True
                reasons.append("DELETE_FIELD_ACCEPTED")

        elif attr_type == "SET_INVALID" and status and is_response_success(status, body):
            flag_sequence = True
            reasons.append("INVALID_VALUE_ACCEPTED")

        elif attr_type == "MANIPULATE_PRODCON" and status and is_response_success(status, body):
            flag_sequence = True
            reasons.append("MANIPULATED_PRODCON_ACCEPTED")

        elif attr_type in ("CHECK_SSRF", "CHECK_XSS", "CHECK_SQLI",
                           "CHECK_PATH_TRAVERSAL", "CHECK_COMMAND_INJECTION", "CHECK_UPLOAD"):
            if VOAPI2_AVAILABLE:

                vuln_param_info = metadata.get("vuln_param_info", {}).get(i, {})
                vuln_type = metadata.get("vuln_type")

                if vuln_type:

                    detection_metadata = {
                        "location_marker": vuln_param_info.get("location_marker"),
                        "payload": vuln_param_info.get("payload"),
                        "vuln_type": vuln_type,
                        "webshell_file": vuln_param_info.get("webshell_file"),
                        "extension": vuln_param_info.get("extension"),
                        "detection_string": vuln_param_info.get("detection_string")
                    }

                    detected, evidence = voapi2.check_vulnerability_detection(
                        vuln_type, msg, response, detection_metadata
                    )

                    if detected:
                        flag_sequence = True
                        reasons.append(f"{attr_type}_DETECTED: {evidence}")

    if property_id == "SQLI_GET" and VOAPI2_AVAILABLE and len(messages) >= 3 and len(responses) >= 3:
        sqli_response = responses[-3]
        valid1_response = responses[-2]
        valid2_response = responses[-1]

        detected, evidence = voapi2.check_sqli_get_comparison(
            sqli_response, valid1_response, valid2_response
        )

        if detected:
            flag_sequence = True
            reasons.append(f"SQLI_GET_COMPARISON: {evidence}")

    if "WRONG_SENDER" in property_id:
        for msg, response in zip(messages, responses):
            status = response.get("status_code")
            resp = getattr(msg, 'resp', None)

            if not resp:
                continue

            body = response.get("body", {})

            if status and is_response_success(status, body):
                method = getattr(msg, 'method', '')

                if isinstance(body, str):
                    try:
                        import json
                        body = json.loads(body)
                    except:
                        body = {}

                if method != "DELETE":
                    if isinstance(body, dict) and len(body) > 0:
                        flag_sequence = True
                        reasons.append("WRONG_SENDER_ACCEPTED")
                else:

                    flag_sequence = True
                    reasons.append("WRONG_SENDER_ACCEPTED")

    return (flag_sequence, reasons)

def clear_fuzzing_sequence_log_dir() -> None:

    log_dir = "./dsl_fuzzing/fuzzing-sequence-log"
    if os.path.exists(log_dir):
        import shutil
        shutil.rmtree(log_dir)
    os.makedirs(log_dir, exist_ok=True)

def create_campaign_directory() -> str:

    from datetime import datetime
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    campaign_dir = os.path.join("fuzzer_resources/reports", f"campaign_{timestamp}")
    os.makedirs(campaign_dir, exist_ok=True)
    return campaign_dir

def create_sequence_log_dir(seq_num: int, property_id: str, flagged: int) -> str:

    dir_name = f"seq_{seq_num}:{property_id}:{flagged}"
    log_dir = os.path.join("./dsl_fuzzing/fuzzing-sequence-log", dir_name)
    os.makedirs(log_dir, exist_ok=True)
    return log_dir

def main():

    import argparse

    parser = argparse.ArgumentParser(description="DSL-based Security Property Fuzzing Generator")
    parser.add_argument("--count", type=int, default=DSL_MAX_SEQUENCES,
                       help=f"Number of sequences to generate (default: {DSL_MAX_SEQUENCES})")
    parser.add_argument("--dispatch", action="store_true", default=DSL_AUTO_DISPATCH,
                       help=f"Dispatch sequences to proxy (default: {DSL_AUTO_DISPATCH})")
    parser.add_argument("--save", type=str, default=DSL_OUTPUT_FILE if DSL_SAVE_SEQUENCES else None,
                       help=f"Save sequences to file (default: {DSL_OUTPUT_FILE if DSL_SAVE_SEQUENCES else 'not saved'})")
    parser.add_argument("--max-hours", type=float, default=DSL_MAX_RUNTIME_HOURS,
                       help=f"Maximum runtime in hours (default: {DSL_MAX_RUNTIME_HOURS}, 0=no limit)")

    args = parser.parse_args()

    random.seed(config.RANDOM_SEED)


    load_clients_once()

    authorization_info = assign_client_authorizations()
    all_clients, user_set_1, user_set_2 = get_client_sets()
    horizontal_mapping = build_horizontal_mapping(user_set_1, user_set_2)
    prefix_signatures = load_prefix_message_signatures()


    try:
        properties_data = load_json(DSL_SECURITY_PROPERTIES_PATH)
        global_settings = properties_data.get("global_settings", {})
        properties = properties_data.get("properties", [])
    except FileNotFoundError:
        return
    except Exception as e:
        return

    if not properties:
        return

    validation_errors = validate_security_properties(properties)
    if validation_errors:
        for error in validation_errors:
            log_validation_error(error)
        return

    clear_fuzzing_sequence_log_dir()
    campaign_dir = create_campaign_directory()

    fuzz_seq_time_log_path = init_fuzz_seq_time_log(config.TARGET_NAME, config.LLM_PROVIDER)

    tracker = PropertyTracker()

    generated_hashes: Set[str] = set()


    start_time = time.time()
    max_runtime_seconds = args.max_hours * 3600 if args.max_hours > 0 else float('inf')

    generated_sequences = []
    sequence_count = 0

    while sequence_count < args.count:

        elapsed = time.time() - start_time
        if elapsed >= max_runtime_seconds:
            break

        selected_property = select_security_property(properties, tracker)

        if selected_property is None:
            break

        property_id = selected_property.get("property_id")
        property_name = selected_property.get("name", "Unnamed")

        if args.dispatch:
            None
        else:
            None

        result = generate_sequence_from_property(
            selected_property, global_settings,
            authorization_info, user_set_1, user_set_2,
            horizontal_mapping, prefix_signatures
        )

        if result is None:
            tracker.record_failure(property_id)
            continue

        meta_info_seq, message_shells, metadata = result

        seq_hash = compute_sequence_hash(meta_info_seq)
        if seq_hash in generated_hashes:
            tracker.record_failure(property_id)
            continue

        generated_hashes.add(seq_hash)


        if args.dispatch and dispatch_sequence:
            seq_start_time = get_utc5_timestamp()
            try:

                seq_num = get_next_fuzzing_sequence_id()

                log_dir_main = create_sequence_log_dir(seq_num, property_id, 0)

                responses = dispatch_sequence(meta_info_seq, proxy_mode="FUZZING", sequence_log_dir=log_dir_main)

                should_retry = False
                retry_reason = None

                if responses:
                    for i, r in enumerate(responses):
                        status = r.get("status", 0)
                        is_target = meta_info_seq[i].get("target_message", False) if i < len(meta_info_seq) else False

                        if status in [401, 403]:
                            should_retry = True
                            retry_reason = f"401/403 detected (message {i}, status {status})"
                            break

                        if not is_target and (status < 200 or status >= 300):
                            should_retry = True
                            retry_reason = f"non-target message failed (message {i}, status {status})"
                            break

                if should_retry:
                    responses = dispatch_sequence(meta_info_seq, proxy_mode="FUZZING", sequence_log_dir=log_dir_main)


                if SEQUENCE_DELAY > 0:
                    time.sleep(SEQUENCE_DELAY)

                attr_flag, attr_reasons = validate_attr_based(property_id, message_shells, responses, metadata)
                resp_failures = validate_resp(property_id, message_shells, responses)

                flag_sequence = attr_flag or len(resp_failures) > 0
                flagged = 1 if flag_sequence else 0

                if flagged != 0:
                    new_log_dir_main = create_sequence_log_dir(seq_num, property_id, flagged)
                    if log_dir_main != new_log_dir_main and os.path.exists(log_dir_main):
                        os.rename(log_dir_main, new_log_dir_main)
                        log_dir_main = new_log_dir_main

                write_fuzzing_sequence_log(
                    log_dir=log_dir_main,
                    seq_id=seq_num,
                    property_id=property_id,
                    property_type=property_id,
                    property_name=property_name,
                    meta_info=meta_info_seq,
                    responses=responses,
                    message_shells=message_shells,
                    validation_failures=resp_failures,
                    vulnerability_detected=flag_sequence,
                    metadata=metadata
                )

                if flag_sequence:
                    report_dir = os.path.join(campaign_dir, f"seq_{seq_num}:{property_id}:1")
                    os.makedirs(report_dir, exist_ok=True)

                    write_fuzzing_sequence_log(
                        log_dir=report_dir,
                        seq_id=seq_num,
                        property_id=property_id,
                        property_type=property_id,
                        property_name=property_name,
                        meta_info=meta_info_seq,
                        responses=responses,
                        message_shells=message_shells,
                        validation_failures=resp_failures,
                        vulnerability_detected=True,
                        metadata=metadata
                    )

                    all_reasons = attr_reasons + [f['failure_type'] for f in resp_failures]


                seq_end_time = get_utc5_timestamp()
                folder_name = os.path.basename(log_dir_main)
                append_fuzz_seq_time_log(folder_name, seq_start_time, seq_end_time, flagged)

            except Exception as e:

                seq_end_time = get_utc5_timestamp()
                folder_name = f"seq_{seq_num}:{property_id}:ERR" if 'seq_num' in dir() else "unknown"
                append_fuzz_seq_time_log(folder_name, seq_start_time, seq_end_time, 0)

        generated_sequences.append({
            "property_id": property_id,
            "property_name": property_name,
            "sequence": meta_info_seq
        })
        tracker.record_execution(property_id)

        sequence_count += 1


    if args.save and generated_sequences:
        save_json(args.save, generated_sequences)

if __name__ == "__main__":
    main()
