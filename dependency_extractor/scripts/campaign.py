
import json
import os
import shutil
import sys
import time
from functools import partial
from pathlib import Path
from typing import Dict, Any, List, Tuple, Set, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

import config as main_config
from preprocessing.scripts.build_graph_utils import endpoint_is_prefix, method_rank, parse_op_key
from dependency_sequence_generation_modules.scripts.data_loader import group_consumers_from_ranked, consumer_items_satisfied_in_RS, collect_PS_from_RS, log_print, norm_okey_tuple, save_json
from dependency_sequence_generation_modules.scripts.sequence_builder import build_sequences_for_pc_combo
from dependency_sequence_generation_modules.scripts.combo_selection import _select_best_combos
from dependency_sequence_generation_modules.scripts.dependency_tracking import (
    mark_confirmed_for_R, propagate_confirmed_dependencies, boost_matching_leaf_candidates,
    assign_acting_senders, annotate_prefix_messages,
    build_assumed_dep_graph, update_assumed_dep_graph, ASSUMED_DEP_GRAPH
)
from dependency_sequence_generation_modules.scripts.scoring import _boost_same_leaf_if_unique, _choose_by_priority
from dependency_sequence_generation_modules.scripts.field_utils import update_field_producer_mapping
from dependency_sequence_generation_modules.scripts.logging_utils import get_next_sequence_id, create_sequence_log_dir, init_restler_proxy_log, write_sequence_generator_log, save_successful_sequence_report, extract_and_save_access_sequences, is_response_success
from dependency_sequence_generation_modules.scripts.graph_operations import preprocess_pc_ranked_for_testing, rebuild_graph_from_ranked, refresh_pc_ranked_after_progress, build_pc_assign_current
from dependency_sequence_generation_modules.scripts.access_sequence_utils import save_inferred_access_sequence
from dependency_sequence_generation_modules.scripts import config
from dependency_sequence_generation_modules.scripts.success_pattern_learner import update_success_graph, save_graph_to_file, get_graph_stats
from dependency_sequence_generation_modules.scripts.dep_log_utils import (
    start_pre_campaign, end_pre_campaign, start_campaign, end_campaign,
    record_sequence_dispatch, get_utc5_timestamp, write_dep_log_file, append_seq_time_log
)
from dispatchers.sequence_dispatcher import dispatch_sequence

def compute_RS_PS(pc_ranked: Dict[str, Any],
                  pc_desc_ops: Dict[Tuple[str, str], Dict[str, Any]]) -> Tuple[Set[Tuple[str, str]], Set[Tuple[str, str, str]]]:

    groups_mandatory = group_consumers_from_ranked(pc_ranked, only_mandatory=True)
    ops_all: Set[Tuple[str, str]] = set(pc_desc_ops.keys())

    RS: Set[Tuple[str, str]] = set()
    for opk in ops_all:
        mandatory_items = groups_mandatory.get(opk, [])
        if not mandatory_items:
            RS.add(opk)

    changed = True
    while changed:
        changed = False
        for opk in ops_all:
            if opk in RS:
                continue

            mandatory_items = groups_mandatory.get(opk, [])
            if not mandatory_items:
                continue

            if consumer_items_satisfied_in_RS(mandatory_items, RS):
                RS.add(opk)
                changed = True

    PS = collect_PS_from_RS(RS, pc_desc_ops)
    return RS, PS

def _best_assumed_in_PS(cands: List[Dict[str, Any]], PS: Set[Tuple[str, str, str]]) -> Dict[str, Any]:

    xs = [c for c in cands or [] if (c.get("type") or "").lower() not in ("confirmed", "definite", "assumed")]
    xs = [c for c in xs if ((c.get("producer_op", {}).get("method") or "").upper(),
                            (c.get("producer_op", {}).get("endpoint") or ""),
                            c.get("producer_field") or "") in PS]
    xs.sort(key=lambda c: float(c.get("final_score", 0.0)), reverse=True)
    return xs[0] if xs else {}

def _sum_scores_of_best_assumed_in_PS(groups: Dict[Tuple[str, str], List[Dict[str, Any]]],
                                       opk: Tuple[str, str],
                                       PS: Set[Tuple[str, str, str]]) -> float:

    s = 0.0
    for it in groups.get(opk, []):
        b = _best_assumed_in_PS(it.get("candidates") or [], PS)
        if b:
            s += float(b.get("final_score", 0.0))
    return s

def _has_update_or_delete_segment(endpoint: str) -> bool:

    segments = endpoint.split('/')
    for seg in segments:
        seg_lower = seg.lower()
        if seg_lower == 'update' or seg_lower == 'delete' or seg_lower == 'token':
            return True
    return False

def _pick_best_by_criteria(
    candidates: List[Tuple[str, str]],
    RS_combined: Set[Tuple[str, str]],
    op_metadata: Dict[Tuple[str, str], Dict[str, Any]]
) -> Tuple[str, str]:

    if not candidates:
        raise ValueError("Cannot pick from empty candidates list")

    if len(candidates) == 1:
        return candidates[0]

    def get_meta(opk):
        return op_metadata.get(opk, {
            'has_prefix_in_RS': False,
            'method_prio': 999,
            'ncons': 999,
            'sum_best': 0.0
        })

    with_prefix = [c for c in candidates if get_meta(c).get('has_prefix_in_RS', False)]
    without_prefix = [c for c in candidates if not get_meta(c).get('has_prefix_in_RS', False)]

    if with_prefix and without_prefix:
        candidates = with_prefix

    if len(candidates) == 1:
        return candidates[0]

    prefix_ops = []
    non_prefix_ops = []
    for c in candidates:
        _, c_endpoint = c
        is_prefix_of_others = False
        for other in candidates:
            if other == c:
                continue
            _, other_endpoint = other
            if endpoint_is_prefix(c_endpoint, other_endpoint) and c_endpoint != other_endpoint:
                is_prefix_of_others = True
                break
        if is_prefix_of_others:
            prefix_ops.append(c)
        else:
            non_prefix_ops.append(c)

    if prefix_ops and non_prefix_ops:
        candidates = prefix_ops

    if len(candidates) == 1:
        return candidates[0]

    def sort_key(opk):
        meta = get_meta(opk)
        return (
            meta.get('method_prio', 999),
            meta.get('ncons', 999),
            -meta.get('sum_best', 0.0)
        )

    candidates_sorted = sorted(candidates, key=sort_key)
    return candidates_sorted[0]

def topsort_with_criteria(
    RT_ops: Set[Tuple[str, str]],
    RS_combined: Set[Tuple[str, str]],
    op_metadata: Dict[Tuple[str, str], Dict[str, Any]]
) -> List[Tuple[str, str]]:

    if not RT_ops:
        return []

    in_degree = {op: 0 for op in RT_ops}

    for op in RT_ops:

        incoming = ASSUMED_DEP_GRAPH.get("reverse_adjacency", {}).get(op, set())
        for src in incoming:
            if src in RT_ops:
                in_degree[op] += 1

    result = []
    remaining = set(RT_ops)

    while remaining:

        zero_in_degree = [op for op in remaining if in_degree[op] == 0]

        if not zero_in_degree:

            zero_in_degree = list(remaining)

        best = _pick_best_by_criteria(zero_in_degree, RS_combined, op_metadata)

        result.append(best)
        remaining.remove(best)

        successors = ASSUMED_DEP_GRAPH.get("adjacency", {}).get(best, set())
        for succ in successors:
            if succ in remaining:
                in_degree[succ] -= 1

    return result

def _get_method_priority(method: str, endpoint: str, all_RT_ops: Set[Tuple[str, str]]) -> int:

    method_upper = method.upper()

    if method_upper == "POST" and _has_update_or_delete_segment(endpoint):
        return 5

    if method_upper == "POST":
        return 1

    if method_upper == "PUT":
        has_post_prefix = any(
            m == "POST" and endpoint_is_prefix(e, endpoint) and e != endpoint
            for m, e in all_RT_ops
        )
        if has_post_prefix:
            return 3
        else:
            return 2

    if method_upper == "GET":
        return 4

    if method_upper in ("PATCH", "DELETE"):
        return 5

    return 5

def _count_endpoint_segments(endpoint: str) -> int:

    segments = [s for s in endpoint.split('/') if s]
    return len(segments)

def _is_creator_of(Rt: Tuple[str, str], R: Tuple[str, str], RS_union_RT: Set[Tuple[str, str]]) -> bool:

    Rt_method, Rt_endpoint = Rt
    R_method, R_endpoint = R

    if Rt == R:
        return False

    if not endpoint_is_prefix(Rt_endpoint, R_endpoint):
        return False

    Rt_method_upper = Rt_method.upper()

    if Rt_method_upper == "POST":
        return True

    if Rt_method_upper == "PUT":

        has_post_prefix = any(
            m.upper() == "POST" and endpoint_is_prefix(e, Rt_endpoint)
            for m, e in RS_union_RT
        )
        if not has_post_prefix:
            return True

    return False

def _find_all_creators_transitive(R: Tuple[str, str], RS: Set[Tuple[str, str]], RT: Set[Tuple[str, str]]) -> Set[Tuple[str, str]]:

    RS_union_RT = RS | RT
    all_creators = set()
    to_check = [R]
    checked = set()

    while to_check:
        current = to_check.pop()
        if current in checked:
            continue
        checked.add(current)

        for candidate in RS_union_RT:
            if _is_creator_of(candidate, current, RS_union_RT):

                if candidate in RS:
                    if candidate not in all_creators:
                        all_creators.add(candidate)
                        to_check.append(candidate)

    return all_creators

def _get_transitive_dependencies(opk: Tuple[str, str]) -> Set[Tuple[str, str]]:

    dependencies = set()
    visited = set()
    queue = [opk]

    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)

        direct_deps = ASSUMED_DEP_GRAPH.get("reverse_adjacency", {}).get(current, set())
        for dep in direct_deps:
            if dep not in dependencies:
                dependencies.add(dep)
                queue.append(dep)

    return dependencies

def compute_RT_ranked(pc_ranked: Dict[str, Any],
                     RS_old: Set[Tuple[str, str]],
                     RS_new: Set[Tuple[str, str]],
                     PS: Set[Tuple[str, str]],
                     RS_current: Optional[Set[Tuple[str, str]]] = None,
                     skip_filtering: bool = False) -> Tuple[List[Tuple[Tuple[str, str], List[Dict[str, Any]]]], str]:

    if RS_current is None:
        RS_current = set()

    RS_combined = RS_old | RS_new | RS_current

    groups_mandatory = group_consumers_from_ranked(pc_ranked, only_mandatory=True)

    RT_raw: List[Tuple[Tuple[str, str], List[Dict[str, Any]]]] = []
    fallback_level = "empty"

    if skip_filtering:

        for opk, mandatory_items in groups_mandatory.items():
            if opk not in RS_combined:
                RT_raw.append((opk, mandatory_items))
        if RT_raw:
            fallback_level = "skip"
    else:

        update_assumed_dep_graph(pc_ranked)

        RS_for_deps = RS_old | RS_new

        for opk, mandatory_items in groups_mandatory.items():
            if opk in RS_combined:
                continue

            part1_ok = True
            for it in mandatory_items:
                cands = it.get("candidates") or []
                has_ps = False
                for c in cands:
                    pm = (c.get("producer_op", {}).get("method") or "").upper()
                    pe = (c.get("producer_op", {}).get("endpoint") or "")
                    pf = c.get("producer_field") or ""
                    if (pm, pe, pf) in PS:
                        has_ps = True
                        break
                if not has_ps:
                    part1_ok = False
                    break

            if not part1_ok:
                continue

            needs_rs_new = False
            for it in mandatory_items:
                cands = it.get("candidates") or []
                has_new = False
                for c in cands:
                    pm = (c.get("producer_op", {}).get("method") or "").upper()
                    pe = (c.get("producer_op", {}).get("endpoint") or "")
                    if (pm, pe) in RS_new:
                        has_new = True
                        break
                if has_new:
                    needs_rs_new = True
                    break

            if not needs_rs_new:
                continue

            transitive_deps = _get_transitive_dependencies(opk)
            if not transitive_deps.issubset(RS_for_deps):
                continue

            mandatory_items_for_op = groups_mandatory.get(opk, [])
            RT_raw.append((opk, mandatory_items_for_op))

        if RT_raw:
            fallback_level = "1+2+3"

        if not RT_raw:

            for opk, mandatory_items in groups_mandatory.items():
                if opk in RS_combined:
                    continue

                part1_ok = True
                for it in mandatory_items:
                    cands = it.get("candidates") or []
                    has_ps = False
                    for c in cands:
                        pm = (c.get("producer_op", {}).get("method") or "").upper()
                        pe = (c.get("producer_op", {}).get("endpoint") or "")
                        pf = c.get("producer_field") or ""
                        if (pm, pe, pf) in PS:
                            has_ps = True
                            break
                    if not has_ps:
                        part1_ok = False
                        break

                if not part1_ok:
                    continue

                needs_rs_new = False
                for it in mandatory_items:
                    cands = it.get("candidates") or []
                    has_new = False
                    for c in cands:
                        pm = (c.get("producer_op", {}).get("method") or "").upper()
                        pe = (c.get("producer_op", {}).get("endpoint") or "")
                        if (pm, pe) in RS_new:
                            has_new = True
                            break
                    if has_new:
                        needs_rs_new = True
                        break

                if not needs_rs_new:
                    continue

                mandatory_items_for_op = groups_mandatory.get(opk, [])
                RT_raw.append((opk, mandatory_items_for_op))

            if RT_raw:
                fallback_level = "1+2"

        if not RT_raw:

            for opk, mandatory_items in groups_mandatory.items():
                if opk in RS_combined:
                    continue

                mandatory_items_for_op = groups_mandatory.get(opk, [])
                RT_raw.append((opk, mandatory_items_for_op))

            if RT_raw:
                fallback_level = "none"

    all_RT_ops = {opk for opk, _ in RT_raw}

    op_metadata = {}
    for opk, items in RT_raw:
        method, endpoint = opk

        has_prefix_in_RS = any(
            endpoint_is_prefix(rs_endpoint, endpoint)
            for _, rs_endpoint in RS_combined
        )

        method_prio = _get_method_priority(method, endpoint, all_RT_ops)

        ncons = len(items)

        sum_best = _sum_scores_of_best_assumed_in_PS(groups_mandatory, opk, PS)

        op_metadata[opk] = {
            'has_prefix_in_RS': has_prefix_in_RS,
            'method_prio': method_prio,
            'ncons': ncons,
            'sum_best': sum_best,
            'items': items
        }

    update_assumed_dep_graph(pc_ranked)

    ordered_ops = topsort_with_criteria(all_RT_ops, RS_combined, op_metadata)

    ordered = [(opk, op_metadata[opk]['items']) for opk in ordered_ops]


    return ordered, fallback_level

def _seq_to_pref_edges(order: List[str]) -> List[Tuple[str, str]]:

    return [(order[i], order[i+1]) for i in range(len(order) - 1)]

def score_order_by_pref(order: List[str]) -> int:

    return sum(config.PREF_EDGES.get(edge, 0) for edge in _seq_to_pref_edges(order))

def _make_combo_signature(assignment: Dict[str, Dict[str, Any]], variant_order: List[Tuple[str, str]]) -> Tuple:

    variant_tuple = tuple(variant_order)

    assignment_set = frozenset([
        (
            c_field,
            cand.get("producer_op", {}).get("method", "").upper(),
            cand.get("producer_op", {}).get("endpoint", ""),
            cand.get("producer_field", "")
        )
        for c_field, cand in assignment.items()
    ])

    return (variant_tuple, assignment_set)

def process_prefix_successes(
    meta_info: List[Dict[str, Any]],
    responses: List[Dict[str, Any]],
    RS_old: Set[Tuple[str, str]],
    RS_new: Set[Tuple[str, str]],
    pc_ranked: Dict[str, Any]
) -> List[Tuple[str, str]]:

    newly_discovered = []

    if not meta_info or not responses:
        return newly_discovered

    for i in range(len(responses) - 1):
        if i >= len(meta_info):
            continue

        msg = meta_info[i]
        response = responses[i]

        method = (msg.get("method") or "").upper()
        endpoint = msg.get("template_endpoint") or ""
        status = response.get("status", 0)
        body = response.get("body")

        if not method or not endpoint:
            continue

        op_key = (method, endpoint)

        if not is_response_success(status, body):
            continue

        if op_key in RS_old or op_key in RS_new:
            continue

        RS_new.add(op_key)
        newly_discovered.append(op_key)

        constraints = msg.get("constraints", [])
        chosen_map: Dict[str, Dict[str, Any]] = {}

        for constraint in constraints:
            if constraint.get("assign_type") != "REFERENCE_PC":
                continue

            consumer_field = constraint.get("assignee_field", "")
            reference_value = constraint.get("value", "")

            if not consumer_field or not reference_value or ':' not in reference_value:
                continue

            parts = reference_value.split(':', 1)
            try:
                prod_msg_idx = int(parts[0])
                producer_field_path = parts[1] if len(parts) > 1 else ""
            except (ValueError, IndexError):
                continue

            if prod_msg_idx < 0 or prod_msg_idx >= len(meta_info):
                continue

            prod_msg = meta_info[prod_msg_idx]
            prod_method = (prod_msg.get("method") or "").upper()
            prod_endpoint = prod_msg.get("template_endpoint") or ""

            for item in pc_ranked.get("items", []):
                item_co = item.get("consumer_op", {})
                item_cm = (item_co.get("method") or "").upper()
                item_ce = item_co.get("endpoint") or ""
                item_cf = item.get("consumer_field") or ""

                if item_cm != method or item_ce != endpoint or item_cf != consumer_field:
                    continue

                for cand in item.get("candidates", []):
                    cand_po = cand.get("producer_op", {})
                    cand_pm = (cand_po.get("method") or "").upper()
                    cand_pe = cand_po.get("endpoint") or ""
                    cand_pf = cand.get("producer_field") or ""

                    if cand_pm != prod_method or cand_pe != prod_endpoint:
                        continue

                    if producer_field_path and cand_pf:
                        if producer_field_path in cand_pf or cand_pf in producer_field_path:
                            chosen_map[consumer_field] = cand
                            break
                    elif cand_pf:

                        chosen_map[consumer_field] = cand
                        break
                break

        if chosen_map:
            mark_confirmed_for_R(pc_ranked, op_key, chosen_map)

        access_sequence = []
        for j in range(i + 1):
            acc_msg = meta_info[j]
            access_sequence.append({
                "method": (acc_msg.get("method") or "").upper(),
                "endpoint": acc_msg.get("template_endpoint") or "",
                "constraints": acc_msg.get("constraints", [])
            })

        save_inferred_access_sequence(method, endpoint, access_sequence)

    return newly_discovered

def pre_campaign(
    RS_new: Set[Tuple[str, str]],
    pc_ranked: Dict[str, Any],
    graph_doc: Dict[str, Any],
    pc_desc_ops: Dict[Tuple[str, str], Dict[str, Any]],
    start_time: float,
    max_seconds: float
) -> Tuple[Set[Tuple[str, str]], bool]:

    start_pre_campaign(len(RS_new))


    try:
        from .success_pattern_learner import load_graph_from_file
        graph_path = os.path.join(main_config.FUZZER_RESOURCES_DIR, "success_pattern_graph.json")
        if load_graph_from_file(graph_path):
            stats = get_graph_stats()
    except Exception as e:
        None

    successful_rs: Set[Tuple[str, str]] = set()
    failed_rs: List[Dict[str, Any]] = []

    pc_ranked = preprocess_pc_ranked_for_testing(pc_ranked, graph_doc, _choose_by_priority)

    build_assumed_dep_graph(pc_ranked)

    _, PS = compute_RS_PS(pc_ranked, pc_desc_ops)

    groups = group_consumers_from_ranked(pc_ranked)
    groups_mandatory = group_consumers_from_ranked(pc_ranked, only_mandatory=True)

    RS_combined = RS_new

    def _order_rs_new_for_precampaign(rs_ops: Set[Tuple[str, str]]) -> List[Tuple[str, str]]:

        if not rs_ops:
            return []

        rs_list = list(rs_ops)

        op_metadata = {}
        for opk in rs_list:
            method, endpoint = opk

            is_prefix_of_others = any(
                endpoint_is_prefix(endpoint, other_endpoint) and endpoint != other_endpoint
                for _, other_endpoint in rs_list
            )

            method_prio = _get_method_priority(method, endpoint, rs_ops)

            ncons = len(groups_mandatory.get(opk, []))

            sum_best = _sum_scores_of_best_assumed_in_PS(groups_mandatory, opk, PS)

            op_metadata[opk] = {
                'is_prefix_of_others': is_prefix_of_others,
                'method_prio': method_prio,
                'ncons': ncons,
                'sum_best': sum_best
            }

        def sort_key(opk):
            meta = op_metadata[opk]
            return (
                0 if meta['is_prefix_of_others'] else 1,
                meta['method_prio'],
                meta['ncons'],
                -meta['sum_best']
            )

        return sorted(rs_list, key=sort_key)

    ordered_rs_new = _order_rs_new_for_precampaign(RS_new)


    for R_idx, R_key in enumerate(ordered_rs_new, 1):

        elapsed = time.time() - start_time
        if elapsed > max_seconds:

            return successful_rs, True

        config.PRE_CAMPAIGN_TESTED += 1
        R_method, R_endpoint = R_key


        dep_map: Dict[Tuple[str, str], List[Tuple[str, str, str, Tuple[str, str]]]] = {}

        for item in pc_ranked.get("items", []):
            item_co = item.get("consumer_op", {})
            item_cm = (item_co.get("method") or "").upper()
            item_ce = item_co.get("endpoint") or ""

            if (item_cm, item_ce) != R_key:
                continue

            if not item.get("is_mandatory", True):
                continue

            cf = item.get("consumer_field", "")
            if not cf:
                continue

            for cand in item.get("candidates", []):
                if cand.get("type") not in ["confirmed", "definite"]:
                    continue

                prod_op = cand.get("producer_op", {})
                prod_m = (prod_op.get("method") or "").upper()
                prod_e = prod_op.get("endpoint") or ""
                pf = cand.get("producer_field", "")

                if not prod_m or not prod_e or not pf:
                    continue

                if R_key not in dep_map:
                    dep_map[R_key] = []

                dep_map[R_key].append((cf, pf, (prod_m, prod_e)))
                break

        producers: Set[Tuple[str, str]] = set()
        for cf, pf, prod_tuple in dep_map.get(R_key, []):
            producers.add(prod_tuple)


        sequence_variants = build_sequences_for_pc_combo(
            target_method=R_method,
            target_endpoint=R_endpoint,
            forced_combo=None,
            pc_ranked=pc_ranked,
            PS=PS
        )

        if not sequence_variants:
            config.PRE_CAMPAIGN_FAILED += 1
            failed_rs.append({
                "method": R_method,
                "template_endpoint": R_endpoint,
                "final_status": None,
                "variants_attempted": 0,
                "all_statuses": [],
                "had_producers": len(producers) > 0,
                "producer_count": len(producers),
                "reason": "No valid sequences"
            })
            continue


        success_any_variant = False
        all_statuses = []
        final_status = None

        for seq_variant in sequence_variants:
            variant_idx = seq_variant.get("variant_index", 0)
            meta_info = seq_variant.get("meta_info", [])

            assign_acting_senders(meta_info, config.AUTHORIZATION_INFO)

            annotate_prefix_messages(meta_info, config.PREFIX_SIGNATURES)

            target_msg = meta_info[-1] if meta_info else {}

            seq_counter, seq_id = None, None
            log_dir = None
            if config.PROXY_MODE == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:
                seq_counter, seq_id = get_next_sequence_id()
                try:

                    log_dir = create_sequence_log_dir(seq_id, 0)
                    init_restler_proxy_log(log_dir, meta_info)
                except Exception as e:
                    None

            error_msg = None
            did_retry = False
            seq_start_time = get_utc5_timestamp()
            try:
                responses = dispatch_sequence(
                    meta_info=meta_info,
                    proxy_mode=config.PROXY_MODE,
                    send_to_restler=True,
                    sequence_log_dir=log_dir
                )

                if responses and any(r.get("status") in [401, 403] for r in responses):
                    did_retry = True
                    responses = dispatch_sequence(
                        meta_info=meta_info,
                        proxy_mode=config.PROXY_MODE,
                        send_to_restler=True,
                        sequence_log_dir=log_dir
                    )

            except Exception as e:
                error_msg = f"Dispatch failed: {str(e)}"
                responses = []

            target_status = None
            target_response = None
            if responses and len(responses) > 0:
                target_response = responses[-1] if len(responses) == len(meta_info) else None
                if target_response:
                    target_status = target_response.get("status", None)
                    target_body = target_response.get("body")
                    final_status = target_status
                    all_statuses.append(target_status)

            if target_status is None:
                target_status = 500


            target_success = is_response_success(target_status, target_body if target_response else None)

            record_sequence_dispatch(
                meta_info_len=len(meta_info),
                is_retry=False,
                target_op=R_key,
                target_success=target_success,
                phase="pre_campaign"
            )

            if did_retry:
                record_sequence_dispatch(
                    meta_info_len=len(meta_info),
                    is_retry=True,
                    target_op=R_key,
                    target_success=target_success,
                    phase="pre_campaign"
                )

            write_dep_log_file()

            config.PRE_CAMPAIGN_QUERIES += len(meta_info)
            config.TOTAL_QUERIES_ATTEMPTED += 1

            confirmed_deps = []
            propagated_deps = []

            if target_success:
                config.PRE_CAMPAIGN_2XX += 1
                config.TOTAL_VALID_RESPONSES += 1

                extract_and_save_access_sequences(meta_info, responses)

                save_successful_sequence_report(meta_info, responses)

                order = [norm_okey_tuple(m.get("method"), m.get("template_endpoint")) for m in meta_info]
                for edge in _seq_to_pref_edges(order):
                    config.PREF_EDGES[edge] += 1

                message_order = [(m.get("method"), m.get("template_endpoint")) for m in meta_info]
                update_success_graph(message_order)

                chosen_map: Dict[str, Dict[str, Any]] = {}
                for item in pc_ranked.get("items", []):
                    item_co = item.get("consumer_op", {})
                    item_cm = (item_co.get("method") or "").upper()
                    item_ce = item_co.get("endpoint") or ""

                    if (item_cm, item_ce) != R_key:
                        continue

                    if not item.get("is_mandatory", True):
                        continue

                    cf = item.get("consumer_field", "")
                    if not cf:
                        continue

                    for cand in item.get("candidates", []):
                        if cand.get("type") in ["confirmed", "definite"]:
                            chosen_map[cf] = cand
                            break

                confirmed_deps = mark_confirmed_for_R(pc_ranked, R_key, chosen_map)

                propagated_deps = propagate_confirmed_dependencies(pc_ranked, R_key, chosen_map)

                boost_matching_leaf_candidates(pc_ranked, propagated_deps)

                success_any_variant = True

                process_prefix_successes(meta_info, responses, RS_new, successful_rs, pc_ranked)

                if config.PROXY_MODE == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:
                    try:
                        if log_dir:

                            old_dir_name = os.path.basename(log_dir)
                            new_dir_name = f"{seq_id}:{target_status}"
                            new_log_dir = os.path.join(main_config.SEQUENCE_LOGS_DIR, new_dir_name)

                            if log_dir != new_log_dir:
                                if os.path.exists(new_log_dir):
                                    shutil.rmtree(new_log_dir)
                                os.rename(log_dir, new_log_dir)
                                log_dir = new_log_dir

                            write_sequence_generator_log(
                                log_dir, seq_id, meta_info, responses if responses else [],
                                target_success, confirmed_deps, propagated_deps, error_msg,
                                None, None, pc_ranked
                            )
                    except Exception as e:
                        None
                if seq_id:
                    seq_end_time = get_utc5_timestamp()
                    append_seq_time_log(seq_id, target_status, seq_start_time, seq_end_time)

                break

            if responses:
                process_prefix_successes(meta_info, responses, RS_new, successful_rs, pc_ranked)

            if config.PROXY_MODE == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:
                try:
                    if log_dir:

                        old_dir_name = os.path.basename(log_dir)
                        new_dir_name = f"{seq_id}:{target_status}"
                        new_log_dir = os.path.join(main_config.SEQUENCE_LOGS_DIR, new_dir_name)

                        if log_dir != new_log_dir:
                            if os.path.exists(new_log_dir):
                                shutil.rmtree(new_log_dir)
                            os.rename(log_dir, new_log_dir)
                            log_dir = new_log_dir

                        write_sequence_generator_log(
                            log_dir, seq_id, meta_info, responses if responses else [],
                            target_success, confirmed_deps, propagated_deps, error_msg,
                            None, None, pc_ranked
                        )
                except Exception as e:
                    None

            if seq_id:
                seq_end_time = get_utc5_timestamp()
                append_seq_time_log(seq_id, target_status if target_status else 499, seq_start_time, seq_end_time)

        if success_any_variant:
            successful_rs.add(R_key)
            config.PRE_CAMPAIGN_SUCCESSFUL += 1
        else:
            config.PRE_CAMPAIGN_FAILED += 1
            failed_rs.append({
                "method": R_method,
                "template_endpoint": R_endpoint,
                "final_status": final_status,
                "variants_attempted": len(sequence_variants),
                "all_statuses": all_statuses,
                "had_producers": len(producers) > 0,
                "producer_count": len(producers)
            })

    try:
        os.makedirs(os.path.dirname(config.PRE_CAMPAIGN_FAILED_RS_PATH), exist_ok=True)
        with open(config.PRE_CAMPAIGN_FAILED_RS_PATH, 'w') as f:
            json.dump(failed_rs, f, indent=2)
    except Exception as e:
        None
    try:
        graph_path = os.path.join(main_config.FUZZER_RESOURCES_DIR, "success_pattern_graph.json")
        save_graph_to_file(graph_path)
        stats = get_graph_stats()
    except Exception as e:
        None
    if config.PRE_CAMPAIGN_QUERIES > 0:
        success_rate = (config.PRE_CAMPAIGN_2XX / config.PRE_CAMPAIGN_QUERIES) * 100
    elapsed = time.time() - start_time

    end_pre_campaign()

    return successful_rs, False

def campaign_once(
    pc_ranked: Dict[str, Any],
    graph_doc: Dict[str, Any],
    pc_desc_ops: Dict[Tuple[str, str], Dict[str, Any]],
    iter_idx: int,
    RS_old: Set[Tuple[str, str]],
    RS_new: Set[Tuple[str, str]],
    start_time: float = 0.0,
    max_seconds: float = float('inf')
) -> Tuple[Set[Tuple[str, str]], Dict[str, Any], Dict[str, Any], bool]:

    pc_ranked = preprocess_pc_ranked_for_testing(pc_ranked, graph_doc, _choose_by_priority)

    RS_combined = RS_old | RS_new
    _, PS = compute_RS_PS(pc_ranked, pc_desc_ops)
    RT, fallback_level = compute_RT_ranked(pc_ranked, RS_old, RS_new, PS)

    if not RT and RS_new:
        RS_new_expanded = RS_new | RS_old
        RT, fallback_level = compute_RT_ranked(pc_ranked, set(), RS_new_expanded, PS)
        if RT:

            RS_new = RS_new_expanded
            RS_old = set()
            RS_combined = RS_new

    start_campaign(iter_idx, len(RS_old), len(RS_new), len(RT))



    if RT:
        for idx, (R_key, _) in enumerate(RT, 1):
            method, endpoint = R_key



    for idx, (R_key, _) in enumerate(RT, 1):
        method, endpoint = R_key

    if not RT:
        end_campaign(iter_idx)
        new_graph = rebuild_graph_from_ranked(pc_ranked, _choose_by_priority)
        return set(), pc_ranked, new_graph, False, fallback_level

    groups = group_consumers_from_ranked(pc_ranked)
    RS_current: Set[Tuple[str, str]] = set()
    tested_operations: Set[Tuple[str, str]] = set()
    RT_current = list(RT)
    total_rt_messages = len(RT)

    rt_message_number = 0
    while True:

        next_idx = None
        for idx, (rk, _) in enumerate(RT_current):
            if rk not in tested_operations:
                next_idx = idx
                break

        if next_idx is None:
            break

        R_key, R_items = RT_current[next_idx]
        R_method, R_endpoint = R_key
        rt_message_number += 1


        RT_set = {opk for opk, _ in RT}
        creators_in_RS = _find_all_creators_transitive(R_key, RS_combined, RT_set)

        R_items_filtered = R_items

        if not R_items_filtered:
            tested_operations.add(R_key)
            continue


        PS_new = {(m, e, pf) for (m, e, pf) in PS if (m, e) in RS_new}

        best_combos_all = _select_best_combos(R_items_filtered, RS_new, PS, PS_new, config.TESTED_COMBOS, [], config.MAX_PC_COMBOS_PER_R)

        if not best_combos_all:
            tested_operations.add(R_key)
            continue


        success_any_combo = False
        combos_tested_for_R = 0

        for combo_idx, forced_for_R in enumerate(best_combos_all):
            if combos_tested_for_R >= config.MAX_PC_COMBOS_PER_R:
                break

            combo_number = combo_idx + 1

            combo_score_sum = sum(cand.get("final_score", 0.0) for cand in forced_for_R.values())

            for c_field, cand in forced_for_R.items():
                pm = (cand.get("producer_op", {}).get("method") or "").upper()
                pe = cand.get("producer_op", {}).get("endpoint") or ""
                pf = cand.get("producer_field", "")
                score = cand.get("final_score", 0.0)
                ctype = cand.get("type", "")

            forced_map_with_combo: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {R_key: forced_for_R}

            sequence_variants = build_sequences_for_pc_combo(
                target_method=R_method,
                target_endpoint=R_endpoint,
                forced_combo=forced_map_with_combo,
                pc_ranked=pc_ranked,
                PS=PS
            )

            if not sequence_variants:

                variant_order_tuples = []
                combo_sig = _make_combo_signature(forced_for_R, variant_order_tuples)
                config.TESTED_COMBOS.add(combo_sig)
                continue


            success_any_variant = False

            for seq_variant in sequence_variants:
                variant_idx = seq_variant.get("variant_index", 0)
                meta_info = seq_variant.get("meta_info", [])
                sp_count = seq_variant.get("sp_count", 0)
                message_count = seq_variant.get("message_count", 0)
                variant_number = variant_idx + 1


                variant_order_tuples = [(m.get("method"), m.get("template_endpoint")) for m in meta_info]
                order = [norm_okey_tuple(m.get("method"), m.get("template_endpoint")) for m in meta_info]

                order_score = score_order_by_pref(order)

                assign_acting_senders(meta_info, config.AUTHORIZATION_INFO)

                annotate_prefix_messages(meta_info, config.PREFIX_SIGNATURES)

                target_msg = meta_info[-1] if meta_info else {}


                seq_counter, seq_id = None, None
                log_dir = None
                if config.PROXY_MODE == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:
                    seq_counter, seq_id = get_next_sequence_id()
                    try:

                        log_dir = create_sequence_log_dir(seq_id, 0)
                        init_restler_proxy_log(log_dir, meta_info)
                    except Exception as e:
                        None

                    error_msg = None
                    did_retry = False
                    seq_start_time = get_utc5_timestamp()
                    try:
                        responses = dispatch_sequence(
                            meta_info=meta_info,
                            proxy_mode=config.PROXY_MODE,
                            send_to_restler=True,
                            sequence_log_dir=log_dir
                        )

                        if responses and any(r.get("status") in [401, 403] for r in responses):
                            did_retry = True
                            responses = dispatch_sequence(
                                meta_info=meta_info,
                                proxy_mode=config.PROXY_MODE,
                                send_to_restler=True,
                                sequence_log_dir=log_dir
                            )

                    except Exception as e:
                        error_msg = f"Dispatch failed: {str(e)}"
                        responses = []

                    config.TOTAL_QUERIES_ATTEMPTED += 1

                    if not responses:
                        if not error_msg:
                            error_msg = f"dispatch_sequence returned empty/None for sequence of length {len(meta_info)}"

                    target_status = None
                    target_response = None
                    if responses and len(responses) > 0:
                        target_response = responses[-1] if len(responses) == len(meta_info) else None
                        if target_response:
                            target_status = target_response.get("status", None)


                    if target_status and (400 <= target_status < 600):
                        if target_response:
                            response_body = target_response.get("body", None)

                    if responses:

                        extract_and_save_access_sequences(meta_info, responses)

                        save_successful_sequence_report(meta_info, responses)

                        target_success = False
                        if responses:
                            target_response = responses[-1]
                            target_status = target_response.get("status", 400)
                            target_body = target_response.get("body")
                            target_success = is_response_success(target_status, target_body)

                            if target_success:
                                config.TOTAL_VALID_RESPONSES += 1

                            if not target_success:

                                target_msg_meta = meta_info[-1] if meta_info else {}

                        target_op = (R_method, R_endpoint)

                        record_sequence_dispatch(
                            meta_info_len=len(meta_info),
                            is_retry=False,
                            target_op=target_op,
                            target_success=target_success if not did_retry else False,
                            phase="campaign",
                            campaign_idx=iter_idx
                        )

                        if did_retry:
                            record_sequence_dispatch(
                                meta_info_len=len(meta_info),
                                is_retry=True,
                                target_op=target_op,
                                target_success=target_success,
                                phase="campaign",
                                campaign_idx=iter_idx
                            )

                        write_dep_log_file()

                        confirmed_deps = []
                        propagated_deps = []
                        leaf_matched_deps = []

                        if target_success:

                            for edge in _seq_to_pref_edges(order):
                                config.PREF_EDGES[edge] += 1

                            message_order = [(m.get("method"), m.get("template_endpoint")) for m in meta_info]
                            update_success_graph(message_order)

                            newly_confirmed_direct = mark_confirmed_for_R(pc_ranked, R_key, forced_for_R)

                            newly_confirmed_propagated = propagate_confirmed_dependencies(pc_ranked, R_key, forced_for_R)

                            leaf_matched_deps = boost_matching_leaf_candidates(pc_ranked, newly_confirmed_propagated)

                            all_newly_confirmed = newly_confirmed_direct + newly_confirmed_propagated

                            confirmed_deps = newly_confirmed_direct
                            propagated_deps = newly_confirmed_propagated

                            _boost_same_leaf_if_unique(pc_ranked, R_key, forced_for_R)

                            process_prefix_successes(meta_info, responses, RS_old | RS_new, RS_current, pc_ranked)

                            RS_current.add(R_key)
                            tested_operations.add(R_key)
                            success_any_combo = True
                            success_any_variant = True

                            remaining = [(rk, ri) for rk, ri in RT_current if rk not in tested_operations]
                            if remaining:

                                RS_combined_with_current = RS_old | RS_new | RS_current
                                all_remaining_ops = {rk for rk, _ in remaining}

                                groups_mandatory_for_rerank = group_consumers_from_ranked(pc_ranked, only_mandatory=True)

                                op_metadata_rerank = {}
                                for rk, ri in remaining:
                                    method, endpoint = rk

                                    has_prefix = any(
                                        endpoint_is_prefix(rs_ep, endpoint)
                                        for _, rs_ep in RS_combined_with_current
                                    )

                                    method_prio = _get_method_priority(method, endpoint, all_remaining_ops)

                                    mandatory_items = groups_mandatory_for_rerank.get(rk, [])
                                    ncons = len(mandatory_items)

                                    sum_best = _sum_scores_of_best_assumed_in_PS(groups_mandatory_for_rerank, rk, PS)

                                    op_metadata_rerank[rk] = (has_prefix, method_prio, ncons, sum_best)

                                remaining.sort(key=lambda x: (
                                    -op_metadata_rerank[x[0]][0],
                                    op_metadata_rerank[x[0]][1],
                                    -op_metadata_rerank[x[0]][2],
                                    -op_metadata_rerank[x[0]][3]
                                ))

                                remaining_refreshed = []
                                for rk, _ in remaining:
                                    refreshed_items = groups_mandatory_for_rerank.get(rk, [])
                                    remaining_refreshed.append((rk, refreshed_items))

                                tested_part = [(rk, ri) for rk, ri in RT_current if rk in tested_operations]
                                RT_current = tested_part + remaining_refreshed

                                for idx, (rk, _) in enumerate(remaining_refreshed, 1):
                                    m, e = rk

                            if config.PROXY_MODE == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:

                                log_status = target_status if target_status is not None else 500
                                try:
                                    if log_dir:

                                        old_dir_name = os.path.basename(log_dir)
                                        new_dir_name = f"{seq_id}:{log_status}"
                                        new_log_dir = os.path.join(main_config.SEQUENCE_LOGS_DIR, new_dir_name)

                                        if log_dir != new_log_dir:
                                            if os.path.exists(new_log_dir):
                                                shutil.rmtree(new_log_dir)
                                            os.rename(log_dir, new_log_dir)
                                            log_dir = new_log_dir

                                        write_sequence_generator_log(
                                            log_dir, seq_id, meta_info, responses if responses else [],
                                            target_success if 'target_success' in locals() else False,
                                            confirmed_deps, propagated_deps, leaf_matched_deps,
                                            error_msg, forced_for_R, R_items, pc_ranked,
                                            iter_idx, rt_message_number, total_rt_messages, combo_number, variant_number
                                        )
                                except Exception as e:
                                    None
                            combo_sig = _make_combo_signature(forced_for_R, variant_order_tuples)
                            config.TESTED_COMBOS.add(combo_sig)

                            if seq_id:
                                seq_end_time = get_utc5_timestamp()
                                log_status = target_status if target_status is not None else 499
                                append_seq_time_log(seq_id, log_status, seq_start_time, seq_end_time)

                            break

                        else:

                            if responses:
                                process_prefix_successes(meta_info, responses, RS_old | RS_new, RS_current, pc_ranked)

                            if config.PROXY_MODE == main_config.PROXY_MODE_DEPENDENCY_EXTRACTION:

                                log_status = target_status if target_status is not None else 500
                                try:
                                    if log_dir:

                                        old_dir_name = os.path.basename(log_dir)
                                        new_dir_name = f"{seq_id}:{log_status}"
                                        new_log_dir = os.path.join(main_config.SEQUENCE_LOGS_DIR, new_dir_name)

                                        if log_dir != new_log_dir:
                                            if os.path.exists(new_log_dir):
                                                shutil.rmtree(new_log_dir)
                                            os.rename(log_dir, new_log_dir)
                                            log_dir = new_log_dir

                                        write_sequence_generator_log(
                                            log_dir, seq_id, meta_info, responses if responses else [],
                                            target_success if 'target_success' in locals() else False,
                                            confirmed_deps, propagated_deps, leaf_matched_deps,
                                            error_msg, forced_for_R, R_items, pc_ranked,
                                            iter_idx, rt_message_number, total_rt_messages, combo_number, variant_number
                                        )
                                except Exception as e:
                                    None
                            combo_sig = _make_combo_signature(forced_for_R, variant_order_tuples)
                            config.TESTED_COMBOS.add(combo_sig)

                            if seq_id:
                                seq_end_time = get_utc5_timestamp()
                                log_status = target_status if target_status is not None else 499
                                append_seq_time_log(seq_id, log_status, seq_start_time, seq_end_time)

            combos_tested_for_R += 1

            if success_any_variant:
                success_any_combo = True
                break

            if start_time > 0:
                elapsed_seconds = time.time() - start_time
                if elapsed_seconds >= max_seconds:
                    elapsed_hours = elapsed_seconds / 3600
                    max_hours = max_seconds / 3600
                    end_campaign(iter_idx)
                    return RS_current, pc_ranked, graph_doc, True, fallback_level

        if not success_any_combo:
            tested_operations.add(R_key)

        if start_time > 0:
            elapsed_seconds = time.time() - start_time
            if elapsed_seconds >= max_seconds:
                elapsed_hours = elapsed_seconds / 3600
                max_hours = max_seconds / 3600
                end_campaign(iter_idx)
                return RS_current, pc_ranked, graph_doc, True, fallback_level

    newly_successful = RS_current


    try:
        graph_path = os.path.join(main_config.FUZZER_RESOURCES_DIR, "success_pattern_graph.json")
        save_graph_to_file(graph_path)
        stats = get_graph_stats()
    except Exception as e:
        None
    pc_ranked = refresh_pc_ranked_after_progress(pc_ranked, main_config.TOP_K_PRODUCERS)

    new_graph = rebuild_graph_from_ranked(pc_ranked, _choose_by_priority)

    update_field_producer_mapping_bound = partial(update_field_producer_mapping, field_producer_map=config.FIELD_PRODUCER_MAP)
    pc_assign_current = build_pc_assign_current(pc_ranked, _choose_by_priority, update_field_producer_mapping_bound)
    save_json(config.PC_ASSIGN_CURRENT_PATH, pc_assign_current)

    end_campaign(iter_idx)
    return newly_successful, pc_ranked, new_graph, False, fallback_level
