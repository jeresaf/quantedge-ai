"""Escaped server-rendered read models for the local dashboard."""
from html import escape

def cell(value):
    if value is None:return "—"
    if type(value) is bool:return "Yes" if value else "No"
    return escape(str(value))

def table(caption,headers,rows):
    return ('<div class="table-scroll" tabindex="0" role="region" aria-label="'+cell(caption)+'"><table><caption>'+cell(caption)+'</caption><thead><tr>'
            +''.join('<th scope="col">'+cell(h)+'</th>' for h in headers)+'</tr></thead><tbody>'
            +''.join('<tr>'+''.join('<td>'+cell(v)+'</td>' for v in row)+'</tr>' for row in rows)+'</tbody></table></div>')

def definition(rows):
    return '<dl>'+''.join('<dt>'+cell(k)+'</dt><dd>'+cell(v)+'</dd>' for k,v in rows)+'</dl>'

def section(title,content):
    return '<section><h2>'+cell(title)+'</h2>'+content+'</section>'

def intelligence(snapshot):
    html='<p>Verified retained specialist routes and communication. No external models or live task controls.</p>'
    for a in snapshot["intelligence"]:
        html+=section(a["scenario"],definition((("Task status",a["status"]),("Review decision",a["review"]),
                ("Paper gate",a["gate"]),("Messages",a["message_count"]),("Acknowledged",a["acknowledged_count"]),
                ("Journal head",a["head"])))+table("Specialist evidence",("Role","Routing status","Evidence SHA-256"),
                ((r["role"],r["route_status"],r["evidence_sha256"]) for r in a["roles"]))
                +table("Logical communication",("Sender","Recipient","Status","Acknowledged"),
                ((m["sender"],m["recipient"],m["status"],m["acknowledged"]) for m in a["messages"])))
    return html

def research(snapshot):
    r=snapshot["research"]
    return ('<p>Offline engineering evidence only. No profitability, model training or confirmatory inference.</p>'
            +section("Qualification evidence",definition((("Status",r["status"]),("Observations",r["observations"]),
                    ("Feature records",r["features"]),("Prefix checks",r["prefix_checks"]),("Walk-forward folds",r["folds"]),
                    ("Linked notices",r["linked_notices"]),("Economic evaluations",r["economic_evaluations"]),
                    ("Packet SHA-256",r["packet_sha256"]))))
            +section("Unresolved protocol requirements",definition((("Historical completeness",r["historical_completeness"]),
                    ("Missing references",len(r["missing_references"])),("Draft analysis unit",r["scope_conflict"]["draft_unit"]),
                    ("Execution scope",r["scope_conflict"]["execution_scope"]),("Disposition",r["scope_conflict"]["disposition"])))
                    +'<ul>'+''.join('<li>'+cell(x)+'</li>' for x in r["missing_references"])+'</ul>')
            +section("Outstanding independent review",'<ul>'+''.join('<li>'+cell(x)+'</li>' for x in r["outstanding"])+'</ul>'))

def portfolio(snapshot):
    p=snapshot["portfolio"];s=p["state"]
    return ('<p>Fabricated reference units, not actual balances or a live portfolio.</p>'
            +section("Paper accounting",definition((("Cash units",s["cash"]),("Equity units",s["equity"]),
                    ("Marked exposure units",s["aggregate_exposure"]),("Simulated fees",s["fees_paid"]),
                    ("Reserved cash",s["reservations"]["cash_reserved"]),("Unreserved cash",s["reservations"]["unreserved_cash"]),
                    ("Journal head",p["head"]))))
            +section("Positions",table("Simulated holdings",("Asset label","Quantity","Basis","Mark"),
                    ((k,r["quantity"],r["basis"],r["mark"]) for k,r in sorted(s["positions"].items()))))
            +section("Order lifecycle",table("Simulated transitions",("Sequence","Asset label","Order","Status","Remaining"),
                    ((r["sequence"],r["symbol"],r["order_id"],r["status"],r["remaining"]) for r in p["lifecycle"])))
            +section("Fill inventory",table("Simulated fills",("Asset label","Order","Side","Quantity","Price","Fee"),
                    ((r["symbol"],r["order_id"],r["side"],r["quantity"],r["price"],r["fee"]) for r in p["fills"])))
            +section("Shutdown and recovery",table("Verified fixture cases",("Case","Reason","Status","Reconciled","Restore equal"),
                    ((r["case"],r["reason"],r["status"],r["reconciled"],r["restored_equal"]) for r in p["recoveries"]))))

def operations(snapshot,audit):
    o=snapshot["overview"]
    html=section("Operational evidence",definition((("Snapshot status",snapshot["snapshot_status"]),
                ("Paper packet SHA-256",snapshot["packet_sha256"]),
                ("Full research view available","research" in snapshot),
                ("Source review vetoes",o["source_review_vetoes"]),
                ("Verified recovery copies",o["verified_recovery_copies"]),
                ("Live connectivity","Disabled"),("Emergency controls","Offline fixture CLI only"),
                ("Production admission","Blocked"))))
    if "portfolio" in snapshot:
        html+=section("Recovery evidence",table("Retained shutdown journals",("Case","Status","Reason","Head"),
                    ((r["case"],r["status"],r["reason"],r["head"]) for r in snapshot["portfolio"]["recoveries"])))
    note=("Persistent local journal. Bounded history; no independent rollback protection." if audit.get("persistent") else "Current process only. Bounded history; not a durable or independently authenticated security log.")
    if audit.get("persistent"):
        html+=section("Operational alerts",definition((("Audit head",audit["head"]),("Alert status",", ".join(audit["alerts"]) or "None"))))
    html+=section("Local request audit",'<p>'+cell(note)+' This request is recorded after rendering.</p>'
                  +definition((("Requests recorded",audit["total"]),("Retained requests",audit["retained"])))
                  +table("Recent request outcomes",("Sequence","Method","Route","Authenticated role","HTTP status"),
                    ((r["sequence"],r["method"],r["route"],r["role"],r["status"]) for r in reversed(audit["events"]))))
    return html

def administration(routes,roles):
    return (section("Read-only permission matrix",table("Role access",("Module",*roles),
                    ((label,*("Allowed" if role in allowed else "Denied" for role in roles))
                     for label,allowed in routes.values())))
            +section("Administrative boundaries",'<p>Credentials are provisioned offline. No account mutations, task submission, provider configuration, order submission, emergency-stop activation or release controls are exposed by HTTP. Local Basic authentication is not production identity assurance.</p>'))
