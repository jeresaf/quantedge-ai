"""Review fabricated metadata contracts, without market acquisition or prices."""
import argparse
import json
from .experiment_registry import digest
from .prospective_design import candidate, timing_review

SOURCE="fabricated-hourly-metadata-v1"
ASSETS=("BTCUSDT","ETHUSDT")
COUNT=25
KEYS={"asset","source","open_hour","close_hour","available_hour","revision","sha256"}

def contract():
    body={"classification":"UNAPPROVED_MARKET_DATA_CONTRACT",
          "candidate_sha256":candidate()["sha256"],"fixture_source":SOURCE,
          "approved_real_sources":[],"real_source_selection":None,
          "assets":list(ASSETS),"interval":"1h","time_basis":"UTC",
          "required_completed_bars":COUNT,"required_future_fields":[
              "venue_and_instrument_identity","market_type_and_quote_currency",
              "schema_and_source_version","event_open_and_close_utc",
              "observed_availability_utc","receipt_and_revision_identity",
              "raw_payload_digest_and_manifest","independent_unseen_data_attestation"],
          "missing_data":"HALT_NO_FILL_NO_RETRY",
          "revisions":"REQUIRE_PINNED_AS_OF_VERSION",
          "development_window":None,"evaluation_window":None,
          "real_data_acquisition_authorized":False,"holdout_release_authorized":False,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def seal(row):
    return dict(row,sha256=digest(row))

def fixture(asset):
    if type(asset) is not str or asset not in ASSETS:
        raise ValueError("unknown fixture asset")
    return [seal({"asset":asset,"source":SOURCE,"open_hour":i,
                  "close_hour":i+1,"available_hour":i+1,"revision":1})
            for i in range(COUNT)]

def manifest(asset):
    rows=fixture(asset)
    body={"classification":"FABRICATED_METADATA_MANIFEST_ONLY",
          "contract_sha256":contract()["sha256"],"asset":asset,
          "row_count":COUNT,"rows_sha256":digest(rows)}
    return dict(body,sha256=digest(body))

def review(asset,rows,expected_manifest_sha256):
    expected=manifest(asset)
    if type(expected_manifest_sha256) is not str or expected_manifest_sha256!=expected["sha256"]:
        raise ValueError("reviewed fixture manifest required")
    if type(rows) is not list or len(rows)>COUNT:
        raise ValueError("bounded fixture metadata list required")
    reasons=set()
    for row in rows:
        if type(row) is not dict or set(row)!=KEYS:
            raise ValueError("unexpected metadata fields")
        if any(type(row[k]) is not str or not 1<=len(row[k])<=128
               for k in ("asset","source","sha256")):
            raise ValueError("bounded metadata labels required")
        if any(type(row[k]) is not int or not 0<=row[k]<=100
               for k in ("open_hour","close_hour","available_hour","revision")):
            raise ValueError("bounded metadata integer required")
        if row["asset"]!=asset or row["source"]!=SOURCE:
            reasons.add("SOURCE_OR_ASSET_MISMATCH")
        if row["sha256"]!=digest({k:v for k,v in row.items() if k!="sha256"}):
            reasons.add("ROW_DIGEST_MISMATCH")
        if row["revision"]!=1:
            reasons.add("UNREVIEWED_REVISION")
        if row["close_hour"]!=row["open_hour"]+1:
            reasons.add("INVALID_BAR_INTERVAL")
    timing=timing_review(25,tuple(r["close_hour"] for r in rows),
                         tuple(r["available_hour"] for r in rows),26)
    reasons.update(timing["reasons"])
    if digest(rows)!=expected["rows_sha256"]:
        reasons.add("MANIFEST_CONTENT_MISMATCH")
    body={"classification":"FABRICATED_METADATA_REVIEW_ONLY",
          "asset":asset,"manifest_sha256":expected_manifest_sha256,
          "observed_rows_sha256":digest(rows),"row_count":len(rows),
          "status":"BLOCKED" if reasons else "FIXTURE_METADATA_ACCEPTED",
          "reasons":sorted(reasons),"external_authenticity":"UNVERIFIED",
          "actual_availability_verified":False,"real_data_acquired":False,
          "holdout_accessed":False,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,"release_authorized":False}
    return dict(body,sha256=digest(body))

def altered(rows,index,**changes):
    result=[dict(r) for r in rows]
    body={k:v for k,v in result[index].items() if k!="sha256"}
    body.update(changes)
    result[index]=seal(body)
    return result

def qualification():
    asset=ASSETS[0]
    rows=fixture(asset)
    bad=[dict(r) for r in rows]
    bad[0]["sha256"]="0"*64
    cases=[("nominal",rows,None),
           ("missing",rows[:-1],"INCOMPLETE_OR_NONCONTIGUOUS_INPUT"),
           ("duplicate",rows[:-1]+[rows[-2]],"INCOMPLETE_OR_NONCONTIGUOUS_INPUT"),
           ("out_of_order",rows[1:2]+rows[:1]+rows[2:],"INCOMPLETE_OR_NONCONTIGUOUS_INPUT"),
           ("late",altered(rows,24,available_hour=26),"INVALID_OR_LATE_AVAILABILITY"),
           ("premature",altered(rows,24,available_hour=24),"INVALID_OR_LATE_AVAILABILITY"),
           ("wrong_source",altered(rows,0,source="unreviewed"),"SOURCE_OR_ASSET_MISMATCH"),
           ("wrong_asset",altered(rows,0,asset=ASSETS[1]),"SOURCE_OR_ASSET_MISMATCH"),
           ("revision",altered(rows,0,revision=2),"UNREVIEWED_REVISION"),
           ("interval",altered(rows,0,open_hour=1),"INVALID_BAR_INTERVAL"),
           ("digest",bad,"ROW_DIGEST_MISMATCH"),
           ("resealed_change",altered(rows,0,available_hour=2),"MANIFEST_CONTENT_MISMATCH")]
    results=[]
    for name,items,reason in cases:
        r=review(asset,items,manifest(asset)["sha256"])
        if (r["status"]!=("BLOCKED" if reason else "FIXTURE_METADATA_ACCEPTED")
                or (reason and reason not in r["reasons"])):
            raise RuntimeError("metadata fixture mismatch")
        results.append(dict(case=name,result=r))
    second=review(ASSETS[1],fixture(ASSETS[1]),manifest(ASSETS[1])["sha256"])
    if second["status"]!="FIXTURE_METADATA_ACCEPTED":
        raise RuntimeError("second asset fixture mismatch")
    results.append(dict(case="second_asset_nominal",result=second))
    body={"classification":"MARKET_METADATA_FIXTURE_QUALIFICATION_ONLY",
          "contract_sha256":contract()["sha256"],"cases":results,
          "status":"PASS_DESIGN_FIXTURES_ONLY","actual_api_spend":0,"model_calls":0,
          "real_data_acquired":False,"economic_evaluations":0,"real_orders":0,
          "research_admission":False,"production_admission":False,
          "release_authorized":False,"promotion":"BLOCKED"}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qualification",action="store_true")
    a=p.parse_args()
    print(json.dumps(qualification() if a.qualification else contract(),sort_keys=True))

if __name__=="__main__":
    main()
