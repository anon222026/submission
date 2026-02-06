
import json
import os
import sys
import time
import shutil
import argparse
from pathlib import Path
from typing import Any, Dict, List, Tuple, Set, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config as main_config

from dependency_sequence_generation_modules.scripts.data_loader import (
    log_print, load_json, index_ops_from_pc_desc,
    enrich_pc_ranked_with_mandatory_flags, set_proxy_mode, build_producer_index
)
from dependency_sequence_generation_modules.scripts.field_utils import (
    load_field_producer_mapping
)
from dependency_sequence_generation_modules.scripts.authorization import (
    load_authorization_data, load_prefix_message_signatures
)
from dependency_sequence_generation_modules.scripts.graph_operations import (
    preprocess_pc_ranked_for_testing
)
from dependency_sequence_generation_modules.scripts.scoring import (
    _choose_by_priority
)
from dependency_sequence_generation_modules.scripts.campaign import (
    compute_RS_PS, pre_campaign, campaign_once
)
from dependency_sequence_generation_modules.scripts.dep_log_utils import (
    init_dep_log_file
)
from dependency_sequence_generation_modules.scripts import config as dep_config

def build_pc_assignment_file(pc_ranked: Dict[str, Any]):


    items = pc_ranked.get('items', [])

    assignments = []

    for item in items:
        consumer_op = item.get('consumer_op', {})
        consumer_method = consumer_op.get('method')
        consumer_endpoint = consumer_op.get('endpoint')
        consumer_field = item.get('consumer_field')
        is_mandatory = item.get('is_mandatory', False)

        if not consumer_method or not consumer_endpoint or not consumer_field:
            continue

        candidates = item.get('candidates', [])
        if not candidates:
            continue

        best_candidate = candidates[0]

        producer_op = best_candidate.get('producer_op', {})
        producer_method = producer_op.get('method')
        producer_endpoint = producer_op.get('endpoint')
        producer_field = best_candidate.get('producer_field')
        confidence = best_candidate.get('final_score', 0.0)

        if not producer_method or not producer_endpoint or not producer_field:
            continue

        assignment = {
            "consumer_method": consumer_method,
            "consumer_endpoint": consumer_endpoint,
            "consumer_field": consumer_field,
            "producer_method": producer_method,
            "producer_endpoint": producer_endpoint,
            "producer_field": producer_field,
            "is_mandatory": is_mandatory,
            "confidence": confidence
        }

        assignments.append(assignment)


    mandatory_count = sum(1 for a in assignments if a['is_mandatory'])
    optional_count = len(assignments) - mandatory_count

    output = {
        "version": "pc-assignment/1",
        "target": main_config.TARGET_NAME,
        "note": "Generated from pc-ranked.json at end of dependency extraction",
        "assignments": assignments
    }

    output_path = main_config.PRODUCER_CONSUMER_ASSIGNMENT_PATH

    try:

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)


    except Exception as e:
        None

def main(max_hours_override: Optional[float] = None):

    start_time = time.time()
    max_hours = max_hours_override if max_hours_override is not None else main_config.MAX_SEQUENCE_GENERATION_HOURS
    max_seconds = max_hours * 3600 if max_hours > 0 else float('inf')


    try:
        dyntest_dir = main_config.DYNTEST_DIR
        if os.path.exists(dyntest_dir):
            shutil.rmtree(dyntest_dir)
        os.makedirs(dyntest_dir, exist_ok=True)
    except Exception as e:
        None

    if main_config.PROXY_MODE_DEPENDENCY_EXTRACTION == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:
        try:
            seq_logs_dir = main_config.SEQUENCE_LOGS_DIR
            if os.path.exists(seq_logs_dir):
                shutil.rmtree(seq_logs_dir)
            os.makedirs(seq_logs_dir, exist_ok=True)
        except Exception as e:
            None

    try:
        from dependency_sequence_generation_modules.scripts.access_sequence_utils import flush_inferred_access_sequences
        flush_inferred_access_sequences()
    except Exception as e:
        None

    pc_desc_doc = load_json(main_config.PRODUCER_CONSUMER_PATH)
    pc_ranked = load_json(main_config.PC_RANKED_PATH)
    graph_doc = load_json(main_config.INITIAL_GRAPH_PATH)

    pc_desc_ops = index_ops_from_pc_desc(pc_desc_doc)

    build_producer_index(pc_desc_doc, dep_config.PRODUCER_INDEX)

    pc_ranked = enrich_pc_ranked_with_mandatory_flags(pc_ranked, pc_desc_ops)

    pc_ranked = preprocess_pc_ranked_for_testing(pc_ranked, graph_doc, _choose_by_priority)

    try:
        shutil.copy(main_config.PC_ASSIGN_INITIAL_PATH, main_config.PC_ASSIGN_CURRENT_PATH)
    except Exception as e:
        pass

    load_field_producer_mapping(main_config.PC_ASSIGN_CURRENT_PATH, dep_config.FIELD_PRODUCER_MAP, load_json)

    load_authorization_data(main_config.ACCESS_CONTROL_POLICY_PATH, main_config.USER_AC_CREDENTIALS_PATH,
                           dep_config.AUTHORIZATION_INFO, load_json, log_print)

    load_prefix_message_signatures(main_config.PREFIX_MESSAGES_PATH, dep_config.PREFIX_SIGNATURES,
                                   load_json, log_print)

    set_proxy_mode(main_config.PROXY_MODE_DEPENDENCY_EXTRACTION, dep_config)

    init_dep_log_file(main_config.TARGET_NAME, main_config.LLM_PROVIDER)

    iter_idx = 1
    max_iterations = 100

    RS_old: Set[Tuple[str, str]] = set()
    RS_new: Set[Tuple[str, str]] = set()

    while iter_idx <= max_iterations:

        elapsed_seconds = time.time() - start_time
        elapsed_hours = elapsed_seconds / 3600


        if iter_idx == 1:

            RS_old = set()
            RS_current, _ = compute_RS_PS(pc_ranked, pc_desc_ops)
            RS_new = RS_current

            RS_new, pre_campaign_time_limit = pre_campaign(RS_new, pc_ranked, graph_doc, pc_desc_ops, start_time, max_seconds)

            if pre_campaign_time_limit:
                build_pc_assignment_file(pc_ranked)
                break

            if not RS_new:
                build_pc_assignment_file(pc_ranked)
                sys.exit(1)
        else:

            RS_old = RS_old | RS_new
            RS_new = newly_successful

        if not RS_new:
            None

        newly_successful, pc_ranked, graph_doc, time_limit_reached, fallback_level = campaign_once(
            pc_ranked, graph_doc, pc_desc_ops, iter_idx, RS_old, RS_new,
            start_time, max_seconds
        )


        if time_limit_reached:
            break

        if not newly_successful:

            if fallback_level == "none":
                break
            elif fallback_level == "empty":
                break
            else:
                None
        else:
            for method, endpoint in sorted(newly_successful):
                None
        iter_idx += 1

    final_elapsed_seconds = time.time() - start_time
    final_elapsed_hours = final_elapsed_seconds / 3600

    if dep_config.TOTAL_QUERIES_ATTEMPTED > 0:
        success_rate = (dep_config.TOTAL_VALID_RESPONSES / dep_config.TOTAL_QUERIES_ATTEMPTED) * 100

    build_pc_assignment_file(pc_ranked)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Dependency Extracting Sequence Generator',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('--max-hours', type=float, default=None,
                       help='Maximum runtime in hours (default: from config.MAX_SEQUENCE_GENERATION_HOURS)')
    args = parser.parse_args()


    main(max_hours_override=args.max_hours)
