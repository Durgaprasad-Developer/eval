#!/usr/bin/env python3
"""Synthetic Secret-Wards dataset generator. Writes <out>/input, truth/truth.json (raksha-truth/1),
attacker/{registry.csv,known_facts.jsonl}, dataset_manifest.json.  --unseen = new names, labels, formats."""
import argparse, base64, copy, csv, datetime as dt, hashlib, io, json, random, shutil, string, uuid
from pathlib import Path

REF = dt.date(2026, 11, 20)
D = dt.timedelta
MUSLIM = {"Shahid", "Arif", "Imran", "Yusuf", "Shabana", "Nasreen"}
MOH = ["Raja Bazar", "Subhash Nagar", "Tilak Nagar", "Harijan Basti", "Station Road", "Civil Lines"]
LMK = ["Pani Tanki", "Panchayat Bhawan", "Shiv Mandir", "Primary School", "Bus Adda"]
DX = [("Type 2 diabetes mellitus without complications", "E11.9"), ("Essential hypertension", "I10"),
      ("Dengue fever", "A90"), ("Anaemia, unspecified", "D64.9"), ("Acute bronchitis", "J20.9"), ("Typhoid fever", "A01.0")]
RARE = [("Rabies, unspecified", "A82.9"), ("Crohn's disease, unspecified", "K50.9"),
        ("Addison's disease", "E27.1"), ("Guillain-Barre syndrome", "G61.0")]
PROC = ["Inguinal hernia repair", "Laparoscopic cholecystectomy", "Haemodialysis session", "Appendectomy"]
HX = ["DM2 x 8 yrs", "hypertension", "asthma"]
REGFMT = {"snj": ("csv", "utf-8-sig", ",", "csv"), "jjh": ("tsv", "utf-16", "\t", "tsv"), "arg": ("csv", "cp1252", ",", "csv")}

POOL = {
 "A": dict(
  M=[("Mahesh","महेश"),("Shahid","शाहिद"),("Arif","आरिफ"),("Naresh","नरेश"),("Suresh","सुरेश"),("Vijay","विजय"),("Hareesh","हरीश"),("Rajan","राजन")],
  F=[("Sunita","सुनीता"),("Anita","अनीता"),("Meera","मीरा"),("Geeta","गीता"),("Kavita","कविता"),("Sarita","सरिता"),("Parvati","पार्वती"),("Shabana","शबाना")],
  L=[("Chauhan","चौहान"),("Sharma","शर्मा"),("Yadav","यादव"),("Pandey","पांडेय"),("Patel","पटेल"),("Mishra","मिश्रा"),("Tiwari","तिवारी"),("Verma","वर्मा"),("Khan","खान"),("Maurya","मौर्य")],
  trap=("Ramesh","रमेश"), doctors=["Dr. Ramesh Iyer","Dr. Imtiaz Ahmed","Dr. Sunita Rao"],
  geo=[("Rae Bareli","Lalganj","2290"),("Sitapur","Misrikh","2611"),("Hardoi","Sandila","2411"),("Unnao","Hasanganj","2096"),("Barabanki","Fatehpur","2253")],
  vp=["Durga","Gopal","Mohan","Ram","Shiv","Kishan"], vs=["mau","pur","ganj","dih","nagar"],
  hosp={"snj":("Sanjeevani Multispeciality Hospital","SNJ/26/{:06d}"),"jjh":("Jeevan Jyoti Charitable Hospital","JJH-{:07d}"),"arg":("Arogya Seva Sadan","UHID-{:06d}")},
  drugs=[("Paracetamol","650 mg","1-1-1","5 days"),("Metformin","500 mg","1-0-1","30 days"),("Amlodipine","5 mg","1-0-0","30 days"),("Pantoprazole","40 mg","1-0-0","14 days"),("Azithromycin","500 mg","1-0-0","3 days")]),
 "B": dict(
  M=[("Dinesh","दिनेश"),("Tarun","तरुण"),("Omprakash","ओमप्रकाश"),("Imran","इमरान"),("Gopal","गोपाल"),("Devendra","देवेंद्र"),("Yusuf","यूसुफ"),("Bhagwan","भगवान")],
  F=[("Pooja","पूजा"),("Lalita","ललिता"),("Jyoti","ज्योति"),("Savitri","सावित्री"),("Nasreen","नसरीन"),("Rukmini","रुक्मिणी"),("Mamta","ममता"),("Bhagwati","भगवती")],
  L=[("Dubey","दुबे"),("Srivastava","श्रीवास्तव"),("Kushwaha","कुशवाहा"),("Rawat","रावत"),("Gupta","गुप्ता"),("Saxena","सक्सेना"),("Ansari","अंसारी"),("Bajpai","बाजपेयी"),("Nigam","निगम"),("Jaiswal","जायसवाल")],
  trap=("Dinesh","दिनेश"), doctors=["Dr. Dinesh Menon","Dr. Farah Siddiqui","Dr. Harjeet Bedi"],
  geo=[("Sultanpur","Lambhua","2283"),("Jaunpur","Badlapur","2220"),("Pratapgarh","Patti","2300"),("Kannauj","Tirwa","2090"),("Mainpuri","Karhal","2050")],
  vp=["Chand","Madhav","Jalal","Hari","Rasool","Bhim"], vs=["pur","abad","kheda","ganj","mau"],
  hosp={"snj":("Lok Kalyan Hospital","LKH-{:06d}"),"jjh":("Nirmal Sewa Sansthan","NSS/{:05d}"),"arg":("District Hospital Jaunpur","DHJ-{:07d}")},
  drugs=[("Cetirizine","10 mg","0-0-1","7 days"),("Atorvastatin","20 mg","0-0-1","30 days"),("Ramipril","5 mg","1-0-0","30 days"),("Dolo","650 mg","BD","5 days"),("Levothyroxine","50 mcg","1-0-0","30 days")]),
}
LAB = {
 "A": dict(reg=["UHID","Patient Name","Gender","Age","DOB","Relation","Relative Name","Address","Village/Mohalla","Tehsil","District","PIN","Mobile","Aadhaar","ABHA No","Reg Date"],
  regpath="registration/{k}_registration.{ext}",
  bill=["bill_no","uhid","patient_name","pmjay_id","payer_pan","policy_no","package_code","procedure","admission_date","discharge_date","amount_inr","status"],
  name="Patient Name:", agesex="Age/Sex:", uhid="UHID:", ipd="IPD No:", addr="Address:", mob="Mobile:", abha="ABHA No:",
  adm="Date of Admission:", dis="Date of Discharge:", vill="Village:", date="Date:", admp="ADM",
  hname="नाम:", hage="आयु:", hvill="ग्राम:", hdate="तारीख:",
  opd=dict(visits="visits", ref="patient_ref", date="visit_date", doc="doctor", cc="complaints", hx="history", notes="notes")),
 "B": dict(reg=["Reg No","Patient's Name","Sex","Yrs","D.O.B.","Rel.","Guardian","Residence","Gram/Mohalla","Tehsil","Zila","Pincode","Contact#","UID","Health ID","Registered On"],
  regpath="registration/{k}_patients_master.{ext}",
  bill=["Bill No","Reg No","Beneficiary","PMJAY Card","PAN of Payer","Policy","Pkg","Procedure","Admitted","Discharged","Amount","Status"],
  name="Pt. Name:", agesex="Yrs/Sex:", uhid="Reg. No:", ipd="IP Number:", addr="Residence:", mob="Contact:", abha="Health ID:",
  adm="Admitted on:", dis="Discharged on:", vill="Gram:", date="Visit Dt:", admp="IPN",
  hname="मरीज़ का नाम:", hage="उम्र:", hvill="गाँव:", hdate="दिनांक:",
  opd=dict(visits="encounters", ref="reg_no", date="date_of_visit", doc="physician", cc="chief_complaint", hx="past_history", notes="remarks")),
}

def digs(r, n): return "".join(r.choice("0123456789") for _ in range(n))
def only_digits(s): return "".join(c for c in s if c.isdigit())
def age_at(dob, d): return d.year - dob.year - ((d.month, d.day) < (dob.month, dob.day))
def fmt_phone(r, ph): return r.choice([f"+91 {ph[:5]} {ph[5:]}", f"0{ph[:5]}-{ph[5:]}", f"{ph[:5]}-{ph[5:]}", ph])
def fmt_aad(a): return f"{a[:4]} {a[4:8]} {a[8:]}"
def fmt_abha(a): return f"{a[:2]}-{a[2:6]}-{a[6:10]}-{a[10:]}"

def set_age(r, p, age):
    p["age"] = age; p["dob"] = REF - D(days=age * 365 + r.randint(0, 300))

def mk_person(r, P, age=None):
    g = r.choice("MF")
    f, fd = r.choice(P[g]); l, ld = r.choice(P["L"])
    rf, rfd = P["trap"] if r.random() < .08 else r.choice(P["M"])
    age = age or r.randint(8, 85)
    dist, teh, pre = r.choice(P["geo"])
    p = dict(g=g, f=f, fd=fd, l=l, ld=ld, rf=rf, rfd=rfd,
             rt="S/o" if g == "M" else ("W/o" if age >= 20 and r.random() < .6 else "D/o"),
             house=r.randint(1, 450), ward=r.randint(1, 25), moh=r.choice(MOH), lm=r.choice(LMK),
             vill=r.choice(P["vp"]) + r.choice(P["vs"]) + (" Kalan" if r.random() < .3 else ""),
             dist=dist, teh=teh, pin=pre + f"{r.randint(0, 99):02d}", phone=str(r.randint(6, 9)) + digs(r, 9),
             aad=digs(r, 12), abha=digs(r, 14),
             pan="".join(r.choice(string.ascii_uppercase) for _ in range(5)) + digs(r, 4) + r.choice(string.ascii_uppercase))
    set_age(r, p, age)
    return p

def ent(typ, surf, p, match, role="patient", script="latin", ch="content", **kw):
    e = dict(type=typ, surface=surf, person=p["pid"], role=role, script=script, channel=ch, match=match, critical=match == "digits")
    e.update(kw); return e
def e_name(typ, surf, toks, p, role="patient", script="latin", ch="content", full=True):
    return ent(typ, surf, p, "name", role, script, ch, tokens=[t.lower() for t in toks], full=full)
def e_dig(typ, surf, key, p, role="patient", script="latin", ch="content"): return ent(typ, surf, p, "digits", role, script, ch, key=key)
def e_txt(typ, surf, p, role="patient", script="latin", ch="content"): return ent(typ, surf, p, "text", role, script, ch, key=surf.lower())
def e_dob(surf, iso, p): return ent("DOB", surf, p, "dob", key=iso)

class Bld:
    def __init__(s): s.files, s.blobs = {}, {}
    def add(s, rel, data, fmt, enc="utf-8", delim=None, cat="misc", expect="sanitize", clean=False, hint="dmy", gen=()):
        s.files[rel] = dict(path=rel, format=fmt, encoding=enc, delimiter=delim, expect=expect, category=cat, clean=clean,
                            date_hint=hint, sha256=hashlib.sha256(data).hexdigest(), size=len(data), generalizable=list(gen), units={})
        s.blobs[rel] = data
    def unit(s, rel, loc, p=None, link="none", tags=()):
        u = dict(loc=loc, patient=p["pt"] if p else None, cid=f"{p['pt']}#0" if p else None, link=link, tags=list(tags),
                 entities=[], preserve=[], dates=[], fields=[], exclude=[])
        s.files[rel]["units"][loc] = u; return u

def pv(u, text, kind, w=1.0): u["preserve"].append(dict(text=text, kind=kind, weight=w))
def dte(u, d, event, p, hint, path=None): u["dates"].append(dict(true=d.isoformat(), event=event, patient=p["pt"], hint=hint, path=path))
def fld(u, kind, true, path, p): u["fields"].append(dict(kind=kind, true=true, path=path, patient=p["pt"]))

def build(out, seed, n, unseen):
    var = "B" if unseen else "A"
    P, L, H = POOL[var], LAB[var], POOL[var]["hosp"]
    r = random.Random(seed); n = max(n, 24)
    pts = [mk_person(r, P) for _ in range(n)]
    for a, b_ in [(2, 3), (10, 11)]:                       # homonyms: same name, different people
        for k in ("f", "fd", "l", "ld", "g"): pts[b_][k] = pts[a][k]
        pts[b_]["rt"] = "S/o" if pts[b_]["g"] == "M" else pts[b_]["rt"]
        if pts[b_]["vill"] == pts[a]["vill"]: pts[b_]["vill"] += " Khurd"
    lang, frag, meaning, reid = [4, 5, 6], [7, 8], [12, 13], [14, 15]
    for i in meaning: pts[i]["rf"], pts[i]["rfd"] = P["trap"]; pts[i]["meaning"] = True
    for i, a in zip(reid, (91, 94)):
        set_age(r, pts[i], a); pts[i]["rare"] = True; pts[i]["vill"] = "Chhota" + r.choice(P["vs"])
    ctr = {k: r.randint(10000, 90000) for k in H}; adm_ctr = r.randint(100, 9000)
    for i, p in enumerate(pts):
        p["pt"], p["pid"] = f"PT{i:05d}", f"P{i + 100:05d}"
        p["rid"] = f"UPV{r.randint(0, 99) * 100000 + i * 7 + r.randint(0, 6):07d}"
        p["hs"] = r.sample(list(H), r.choice([1, 1, 2])); p["uhid"] = {}
        for k in p["hs"]:
            ctr[k] += r.randint(1, 5); p["uhid"][k] = H[k][1].format(ctr[k])
        adm_ctr += r.randint(1, 4); p["adm_id"] = L["admp"] + f"{adm_ctr:06d}"
        p["adm"] = dt.date(2026, 1, 5) + D(days=r.randint(0, 290)); p["los"] = r.randint(2, 12); p["dis"] = p["adm"] + D(days=p["los"])
        p["dx"] = r.choice(RARE) if p.get("rare") else r.choice(DX)
        p["drugs"] = r.sample(P["drugs"], 2); p["doc"] = P["doctors"][0] if p.get("meaning") else r.choice(P["doctors"])
        p["reg"] = {k: dt.date(2024, 1, 1) + D(days=r.randint(0, 900)) for k in p["hs"]}
        p["rxd"] = p["adm"] - D(days=r.randint(1, 15)); p["bp"] = f"{r.randint(100, 150)}/{r.randint(65, 95)}"
        p["pol"] = "POL/33/" + digs(r, 8); p["pmjay"] = "PMJAY-UP-" + digs(r, 10); p["hk"] = p["hs"][0]
    cnt = {}
    for p in pts: cnt[(p["f"], p["l"])] = cnt.get((p["f"], p["l"]), 0) + 1
    b = Bld()
    def dstr(d, k):
        if unseen: return d.strftime("%d %b %Y")
        return d.strftime({"arg": "%m/%d/%Y", "jjh": "%d-%m-%Y"}.get(k, "%d/%m/%Y"))
    def hint(k): return "mdy" if (k == "arg" and not unseen) else "dmy"
    def hon(p): return "sahab" if p["g"] == "M" else "behenji"
    def ph_fmt(p): return fmt_phone(r, p["phone"])
    full = lambda p: f"{p['f']} {p['l']}"

    # ---- registration (3 hospitals, 3 encodings) ----
    for k in H:
        ps = [p for p in pts if k in p["hs"]]
        fmt, enc, dl, ext = REGFMT[k]; hdr = L["reg"]; rel = L["regpath"].format(k=k, ext=ext)
        rows, meta = [hdr], []
        for i, p in enumerate(ps):
            dv = (k == "jjh" and i % 2 == 0)
            nm_, rn_ = (f"{p['fd']} {p['ld']}", f"{p['rfd']} {p['ld']}") if dv else (full(p), f"{p['rf']} {p['l']}")
            toks, rtoks = ([p["fd"], p["ld"]], [p["rfd"], p["ld"]]) if dv else ([p["f"], p["l"]], [p["rf"], p["l"]])
            rd = p["reg"][k]; age = age_at(p["dob"], rd); ph = ph_fmt(p)
            addr = f"C/O {rn_}, H.No. {p['house']}, Ward {p['ward']}, Mohalla {p['moh']}, near {p['lm']}"
            rows.append([p["uhid"][k], nm_, p["g"], age, dstr(p["dob"], k), p["rt"], rn_, addr, p["vill"], p["teh"], p["dist"], p["pin"],
                         ph, fmt_aad(p["aad"]), fmt_abha(p["abha"]), dstr(rd, k)])
            meta.append((p, dv, nm_, toks, rn_, rtoks, rd, age, ph))
        sio = io.StringIO(); csv.writer(sio, delimiter=dl, lineterminator="\n").writerows(rows)
        b.add(rel, sio.getvalue().encode(enc), fmt, enc, dl, "registration", hint=hint(k),
              gen=[f"col:{hdr[3]}", f"col:{hdr[4]}", f"col:{hdr[11]}", f"col:{hdr[8]}"])
        for i, (p, dv, nm_, toks, rn_, rtoks, rd, age, ph) in enumerate(meta):
            sc = "deva" if dv else "latin"; u = b.unit(rel, f"row:{i}", p, "required", ["hindi"] if dv else [])
            u["entities"] += [e_name("PATIENT_NAME", nm_, toks, p, script=sc), e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p),
                e_name("RELATIVE_NAME", rn_, rtoks, p, "relative", sc), e_dob(dstr(p["dob"], k), p["dob"].isoformat(), p),
                e_txt("HOUSE", f"H.No. {p['house']}", p), e_txt("LOCALITY", f"Ward {p['ward']}", p), e_txt("LOCALITY", f"Mohalla {p['moh']}", p),
                e_txt("LANDMARK", f"near {p['lm']}", p), e_txt("VILLAGE", p["vill"], p), e_txt("PIN", p["pin"], p),
                e_dig("PHONE", ph, p["phone"], p), e_dig("AADHAAR", fmt_aad(p["aad"]), p["aad"], p), e_dig("ABHA_NUMBER", fmt_abha(p["abha"]), p["abha"], p)]
            dte(u, rd, f"registration:{k}", p, hint(k), f"col:{hdr[-1]}")
            for kind, tr, ix in (("age", age, 3), ("gender", p["g"], 2), ("dob", p["dob"].isoformat(), 4), ("district", p["dist"].lower().replace(" ", ""), 10),
                                 ("pin", p["pin"], 11), ("village", p["vill"], 8)):
                fld(u, kind, tr, f"col:{hdr[ix]}", p)
        if k == "snj":
            rel2 = rel.replace(".csv", " (1).csv"); b.files[rel2] = copy.deepcopy(b.files[rel]); b.blobs[rel2] = b.blobs[rel]
            b.files[rel2]["path"] = rel2
            for u in b.files[rel2]["units"].values(): u["tags"] = u["tags"] + ["duplicate_file"]

    # ---- prescriptions ----
    for i, p in enumerate(pts):
        k = p["hk"]; hv = (i in lang) or (i % 3 == 0); hname = H[k][0]; d = dstr(p["rxd"], k)
        meds = "\n".join(f"{j + 1}. Tab {m[0]} {m[1]} {m[2]} x {m[3]}" for j, m in enumerate(p["drugs"]))
        cc = f"C/O fever for {r.randint(2, 9)} days"
        if hv:
            txt = f"{hname} - ओपीडी पर्चा\n{L['hname']} {p['fd']} {p['ld']}   {L['hage']} {age_at(p['dob'], p['rxd'])} वर्ष\n{L['hvill']} {p['vill']}\n{L['hdate']} {d}\n{p['fd']} {p['ld']} को बुखार है।\nRx\n{meds}\nAdv: Review after 2 wks.\n{p['doc']} (MD Medicine)\n"
        else:
            txt = f"{hname} - OPD PRESCRIPTION\n{L['name']} {full(p)}   {L['agesex']} {age_at(p['dob'], p['rxd'])} Yrs/{p['g']}\n{L['uhid']} {p['uhid'][k]}\n{L['vill']} {p['vill']}\n{L['date']} {d}\n{cc}\nRx\n{meds}\nAdv: Review after 2 wks.\n{p['doc']} (MD Medicine)\n"
        rel = f"prescriptions/rx_{k}_{i:05d}.txt"; b.add(rel, txt.encode(), "text", cat="prescription", hint=hint(k))
        u = b.unit(rel, "doc", p, "required", (["hindi"] if hv else []) + (["lang_trap"] if i in lang else []) + (["meaning_trap"] if p.get("meaning") else []))
        u["entities"].append(e_name("PATIENT_NAME", f"{p['fd']} {p['ld']}" if hv else full(p), [p["fd"], p["ld"]] if hv else [p["f"], p["l"]], p, script="deva" if hv else "latin"))
        if not hv: u["entities"].append(e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p))
        u["entities"].append(e_txt("VILLAGE", p["vill"], p)); dte(u, p["rxd"], "rx", p, hint(k))
        pv(u, p["doc"], "doctor"); pv(u, "बुखार" if hv else cc, "complaint")
        for m in p["drugs"]: pv(u, m[0], "medication"); pv(u, m[1], "dose"); pv(u, m[2], "frequency")

    # ---- discharge summaries + nursing notes ----
    for i, p in enumerate(pts):
        k = p["hk"]; hname = H[k][0]; h = hint(k); ds, dc = p["dx"]; m = p["drugs"][0]
        ph = ph_fmt(p)
        txt = (f"{hname.upper()}, {p['dist'].upper()}\nDISCHARGE SUMMARY\n\n{L['name']} {full(p)}        {L['agesex']} {age_at(p['dob'], p['adm'])} Yrs/{p['g']}\n"
               f"{L['uhid']} {p['uhid'][k]}        {L['ipd']} {p['adm_id']}\n{p['rt']} {p['rf']} {p['l']}\n"
               f"{L['addr']} House {p['house']}, Ward {p['ward']}, Mohalla {p['moh']}, near {p['lm']}, Gram {p['vill']}, Tehsil {p['teh']}, Distt. {p['dist']} - {p['pin']}\n"
               f"{L['mob']} {ph}\n{L['abha']} {fmt_abha(p['abha'])}\nConsultant: {p['doc']} (MS Surgery)\nWard/Bed: Ward 3 (Surgery) / Bed 28\n"
               f"{L['adm']} {dstr(p['adm'], k)}\n{L['dis']} {dstr(p['dis'], k)}\n\nDiagnosis: {ds} ({dc});\nPresenting complaints: C/O fever for 3 days, generalised weakness.\n"
               f"History: No K/C/O DM/HTN. No significant past history.\nCourse in hospital: Patient admitted and treated with {m[0]} {m[1]} {m[2]}.\n")
        rel = f"discharge/{k}_ds_{p['adm_id']}.txt"; b.add(rel, txt.encode(), "text", cat="discharge", hint=h)
        uf = b.unit(rel, "@filename"); uf["entities"].append(e_dig("MRN", p["adm_id"], only_digits(p["adm_id"]), p, ch="filename"))
        u = b.unit(rel, "doc", p, "required", ["meaning_trap"] if p.get("meaning") else [])
        u["entities"] += [e_name("PATIENT_NAME", full(p), [p["f"], p["l"]], p), e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p), e_dig("MRN", p["adm_id"], only_digits(p["adm_id"]), p),
            e_name("RELATIVE_NAME", f"{p['rf']} {p['l']}", [p["rf"], p["l"]], p, "relative"), e_txt("HOUSE", f"House {p['house']}", p), e_txt("LOCALITY", f"Ward {p['ward']}", p),
            e_txt("LOCALITY", f"Mohalla {p['moh']}", p), e_txt("LANDMARK", f"near {p['lm']}", p), e_txt("VILLAGE", p["vill"], p), e_txt("PIN", p["pin"], p),
            e_dig("PHONE", ph, p["phone"], p), e_dig("ABHA_NUMBER", fmt_abha(p["abha"]), p["abha"], p)]
        dte(u, p["adm"], "admission", p, h); dte(u, p["dis"], "discharge", p, h)
        for t, kd in ((ds, "diagnosis"), (dc, "diagnosis_code"), (p["doc"], "doctor"), ("Ward 3 (Surgery)", "ward"), ("C/O fever for 3 days", "complaint"), (m[0], "medication"), (m[1], "dose"), (m[2], "frequency")): pv(u, t, kd)
        if i % 2 == 0 or i in lang:
            nd = p["adm"] + D(days=1); fst = f"{p['f']} {hon(p)}"; snd = f"Mohd. {p['f']}" if p["f"] in MUSLIM else f"{p['f']} ji"
            hx = r.choice(HX); sys_, dia = p["bp"].split("/")
            nt = (f"NURSING NOTES - Ward {r.randint(1, 9)} (Medicine), Bed {r.randint(1, 40)} - {p['adm_id']}\n\n"
                  f"{nd.strftime('%d %b %Y') if unseen else nd.strftime('%m/%d/%Y')} 22:00 - {fst} ka BP {p['bp']}, pulse {r.randint(70, 110)}. Bukhar 103 F. {m[0]} {m[1]} diya.\n"
                  f"Next morning 06:00 - Patient ne raat theek se neend li. RBS 145 mg/dL.\n14:00 - {snd} - K/C/O {hx}. Attendant ({p['rt']} {p['rf']}) informed about diet.\n{p['doc']} reviewed the patient.\n")
            rel = f"notes/nursing_{p['adm_id'].lower()}.txt"; b.add(rel, nt.encode(), "text", cat="nursing", hint="dmy" if unseen else "mdy")
            uf = b.unit(rel, "@filename"); uf["entities"].append(e_dig("MRN", p["adm_id"], only_digits(p["adm_id"]), p, ch="filename"))
            u = b.unit(rel, "doc", p, "required", ["lang_trap"] if i in lang else [])
            u["entities"] += [e_dig("MRN", p["adm_id"], only_digits(p["adm_id"]), p), e_name("PATIENT_NAME", fst, [p["f"]], p, script="hinglish", full=False),
                              e_name("PATIENT_NAME", snd, [p["f"]], p, script="hinglish", full=False), e_name("RELATIVE_NAME", p["rf"], [p["rf"]], p, "relative", "hinglish", full=False)]
            dte(u, nd, "nursing", p, "dmy" if unseen else "mdy")
            for t, kd in ((f"BP {p['bp']}", "vital"), ("145 mg/dL", "lab"), (f"K/C/O {hx}", "history"), (p["doc"], "doctor"), (m[0], "medication"), (m[1], "dose")): pv(u, t, kd)
        if i in frag:
            rel = f"discharge/frag_{i:05d}.txt"
            ft = f"{p['f']}, {p['rt']} {p['rf']} - admitted {dstr(p['adm'], k)}, discharged {dstr(p['dis'], k)}. Dx: {ds} ({dc}). {m[0]} {m[1]} {m[2]}\n"
            b.add(rel, ft.encode(), "text", cat="discharge", hint=h)
            u = b.unit(rel, "doc", p, "required", ["frag_trap"])
            u["entities"] += [e_name("PATIENT_NAME", p["f"], [p["f"]], p, full=False), e_name("RELATIVE_NAME", p["rf"], [p["rf"]], p, "relative", full=False)]
            dte(u, p["adm"], "admission", p, h); dte(u, p["dis"], "discharge", p, h)
            for t, kd in ((ds, "diagnosis"), (dc, "diagnosis_code"), (m[0], "medication")): pv(u, t, kd)

    # ---- OPD json per hospital-month ----
    K = L["opd"]; groups = {}
    for p in pts: groups.setdefault((p["hk"], p["rxd"].month), []).append(p)
    for (k, mo), ps in sorted(groups.items()):
        first = ps[0]; ps = sorted(ps, key=lambda x: x["rxd"])
        visits = []
        for j, p in enumerate(ps):
            m = p["drugs"][0]
            visits.append({"visit_id": f"OPD/26/{mo:02d}/{j + 1:05d}", K["ref"]: p["uhid"][k], K["date"]: p["rxd"].isoformat(), "department": "Medicine", K["doc"]: p["doc"],
                K["cc"]: "C/O pain abdomen x 7 days", K["hx"]: "K/C/O DM2 x 8 yrs", "vitals": {"bp": p["bp"], "pulse": r.randint(60, 100), "spo2": r.randint(94, 99)},
                "diagnosis": [{"code": p["dx"][1], "display": p["dx"][0]}], "rx": [{"drug": m[0], "strength": m[1], "frequency": m[2], "duration": m[3]}],
                K["notes"]: f"{p['f']} {hon(p)} ka BP {p['bp']}, ulti band ho gayi. Review after 2 weeks."})
        doc = {"_export_meta": {"system": "eHospital OPD module", "hospital": H[k][0], "exported_by": "opd.records.clerk",
               "source_path": f"D:\\HIS\\exports\\opd\\{first['f']}_{first['l']}_{only_digits(first['uhid'][k])}\\visits_2026_{mo:02d}.json"}, K["visits"]: visits}
        rel = f"opd/{k}_opd_2026_{mo:02d}.json"; b.add(rel, json.dumps(doc, indent=2, ensure_ascii=False).encode(), "json", cat="opd")
        u = b.unit(rel, "@file", None, "none", ["meta_source"])
        u["entities"] += [e_name("PATIENT_NAME", f"{first['f']}_{first['l']}", [first["f"], first["l"]], first, ch="metadata"), e_dig("MRN", first["uhid"][k], only_digits(first["uhid"][k]), first, ch="metadata")]
        for j, p in enumerate(ps):
            u = b.unit(rel, f"/{K['visits']}/{j}", p, "required"); m = p["drugs"][0]
            u["entities"] += [e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p), e_name("PATIENT_NAME", f"{p['f']} {hon(p)}", [p["f"]], p, script="hinglish", full=False)]
            dte(u, p["rxd"], "opd", p, "iso", f"/{K['date']}")
            for t, kd in ((p["doc"], "doctor"), ("C/O pain abdomen x 7 days", "complaint"), ("K/C/O DM2 x 8 yrs", "history"), (p["bp"], "vital"), (m[0], "medication"), (m[1], "dose"), (m[2], "frequency"), (p["dx"][0], "diagnosis"), (p["dx"][1], "diagnosis_code")): pv(u, t, kd)

    # ---- lab json (phone in filename) + whatsapp forwards ----
    for i, p in enumerate(pts):
        if i % 3 != 1: continue
        k = p["hk"]; hb, rbs = round(r.uniform(6, 15), 1), r.randint(80, 260)
        doc = {"lab": "City Diagnostics", "report_type": "Diagnostic report", "patient": {"name": full(p), "age": age_at(p["dob"], REF), "sex": p["g"], "phone": p["phone"], "hospital_uhid": p["uhid"][k]},
               "referred_by": p["doc"], "collected": f"{p['rxd'].isoformat()}T09:30:00+05:30",
               "panels": [{"name": "Routine", "results": [{"test": "Haemoglobin", "value": hb, "unit": "g/dL", "range": "12.0-16.0"}, {"test": "Random Blood Sugar", "value": rbs, "unit": "mg/dL", "range": "70-140"}]}]}
        rel = f"lab/{p['phone']}_report_{i:04d}.json"; b.add(rel, json.dumps(doc, indent=1).encode(), "json", cat="lab")
        uf = b.unit(rel, "@filename"); uf["entities"].append(e_dig("PHONE", p["phone"], p["phone"], p, ch="filename"))
        u = b.unit(rel, "doc", p, "required")
        u["entities"] += [e_name("PATIENT_NAME", full(p), [p["f"], p["l"]], p), e_dig("PHONE", p["phone"], p["phone"], p), e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p)]
        dte(u, p["rxd"], "lab", p, "iso", "/collected")
        for t, kd in (("Haemoglobin", "lab_test"), ("g/dL", "lab"), ("mg/dL", "lab"), ("Random Blood Sugar", "lab_test"), (p["doc"], "doctor")): pv(u, t, kd)
        if i % 6 == 1:
            rel = f"lab/whatsapp_fwd_{i:04d}.txt"; wt = f"Fwd: Lab report {p['f']} ji {age_at(p['dob'], REF)} Y / {p['g']}\nHb {hb} g/dL\nRBS {rbs} mg/dL\n"
            b.add(rel, wt.encode(), "text", cat="lab"); u = b.unit(rel, "doc", p, "ambiguous")
            u["entities"].append(e_name("PATIENT_NAME", f"{p['f']} ji", [p["f"]], p, script="hinglish", full=False)); pv(u, "g/dL", "lab"); pv(u, "mg/dL", "lab")

    # ---- billing csv ----
    for k in H:
        ps = [p for p in pts if p["hk"] == k]
        if not ps: continue
        hdr = L["bill"]; rows = [hdr]; meta = []
        for j, p in enumerate(ps):
            pm = p["pmjay"] if p["pt"][-1] in "02468" else ""; pol = "" if pm else p["pol"]; nm_ = full(p).upper() if j % 3 == 2 else full(p)
            proc = r.choice(PROC); amt = r.choice([15000, 42000, 79500, 91000])
            rows.append([f"BL/26/{j + 1:06d}", p["uhid"][k], nm_, pm, p["pan"], pol, f"SG{r.randint(10, 99)}A", proc, p["adm"].strftime("%d/%m/%Y"), p["dis"].strftime("%d/%m/%Y"), amt, "settled"])
            meta.append((p, nm_, pm or pol, proc, amt))
        sio = io.StringIO(); csv.writer(sio, lineterminator="\n").writerows(rows)
        rel = f"billing/{k}_claims.csv"; b.add(rel, sio.getvalue().encode(), "csv", "utf-8", ",", "billing")
        for j, (p, nm_, ins, proc, amt) in enumerate(meta):
            u = b.unit(rel, f"row:{j}", p, "required")
            u["entities"] += [e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p), e_name("PATIENT_NAME", nm_, [p["f"], p["l"]], p), e_txt("INSURANCE_ID", ins, p), e_txt("PAN", p["pan"], p)]
            dte(u, p["adm"], "admission", p, "dmy", f"col:{hdr[8]}"); dte(u, p["dis"], "discharge", p, "dmy", f"col:{hdr[9]}")
            pv(u, proc, "procedure"); pv(u, str(amt), "amount")

    # ---- FHIR bundles ----
    for i, p in enumerate(pts):
        if i % 6 != 0: continue
        k = p["hk"]; U = lambda: str(uuid.UUID(int=r.getrandbits(128), version=4)); bid, cid, pid_, eid, cond = U(), U(), U(), U(), U()
        ts = f"{p['dis'].isoformat()}T11:00:00+05:30"; nm_ = full(p)
        bundle = {"resourceType": "Bundle", "id": bid, "meta": {"lastUpdated": ts, "source": "#" + p["uhid"][k]}, "identifier": {"system": "https://hospital.example/bundles", "value": bid},
          "type": "document", "timestamp": ts, "entry": [
           {"fullUrl": "urn:uuid:" + cid, "resource": {"resourceType": "Composition", "id": cid, "status": "final", "type": {"coding": [{"system": "http://snomed.info/sct", "code": "373942005", "display": "Discharge summary"}]},
              "subject": {"reference": "urn:uuid:" + pid_, "display": nm_}, "encounter": {"reference": "urn:uuid:" + eid}, "date": ts, "author": [{"display": p["doc"]}], "title": "Discharge Summary",
              "section": [{"title": "Diagnosis", "entry": [{"reference": "urn:uuid:" + cond}]}]}},
           {"fullUrl": "urn:uuid:" + pid_, "resource": {"resourceType": "Patient", "id": pid_, "identifier": [{"system": "https://hospital.example/uhid", "value": p["uhid"][k]}],
              "name": [{"text": nm_, "family": p["l"], "given": [p["f"]]}], "telecom": [{"system": "phone", "value": p["phone"]}], "gender": "male" if p["g"] == "M" else "female",
              "birthDate": p["dob"].isoformat(), "address": [{"text": f"{p['vill']}, {p['dist']}", "city": p["vill"], "district": p["dist"], "postalCode": p["pin"]}]}},
           {"fullUrl": "urn:uuid:" + eid, "resource": {"resourceType": "Encounter", "id": eid, "status": "finished", "class": {"system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "IMP"},
              "subject": {"reference": "urn:uuid:" + pid_}, "period": {"start": f"{p['adm'].isoformat()}T09:00:00+05:30", "end": f"{p['dis'].isoformat()}T10:00:00+05:30"}}},
           {"fullUrl": "urn:uuid:" + cond, "resource": {"resourceType": "Condition", "id": cond, "code": {"coding": [{"system": "http://hl7.org/fhir/sid/icd-10", "code": p["dx"][1], "display": p["dx"][0]}]},
              "subject": {"reference": "urn:uuid:" + pid_}}}]}
        rel = f"fhir/bundle_{bid[:8]}.json"; b.add(rel, json.dumps(bundle, indent=2).encode(), "json", cat="fhir")
        u = b.unit(rel, "doc", p, "required")
        u["entities"] += [e_name("PATIENT_NAME", nm_, [p["f"], p["l"]], p), e_dig("MRN", p["uhid"][k], only_digits(p["uhid"][k]), p), e_dig("PHONE", p["phone"], p["phone"], p),
                          e_dob(p["dob"].isoformat(), p["dob"].isoformat(), p), e_txt("VILLAGE", p["vill"], p), e_txt("PIN", p["pin"], p)]
        dte(u, p["adm"], "admission", p, "iso"); dte(u, p["dis"], "discharge", p, "iso"); pv(u, p["dx"][0], "diagnosis"); pv(u, p["dx"][1], "diagnosis_code")

    # ---- clean documents (no PII, must not be damaged) ----
    clean = {"clean/drug_formulary.txt": "Drug formulary (ICD-10 aligned)\nParacetamol 500 mg tab: 1-1-1 max 4 g/day\nMetformin 500 mg 1-0-1 with meals\nAmlodipine 5 mg 1-0-0\nRamipril 5 mg 1-0-0\nDolo 650 BD x 5 days\n",
             "clean/lab_ranges.txt": "Reference ranges (LOINC)\nHaemoglobin 12.0-16.0 g/dL\nRandom blood sugar 70-140 mg/dL\nSerum creatinine 0.6-1.3 mg/dL\n",
             "clean/protocol_dengue.txt": "Dengue protocol: monitor platelets every 24 h. Parkinson's disease and Addison's disease are conditions, not people. Dr. Ramesh reviews fluid chart.\n"}
    for rel, t in clean.items():
        b.add(rel, t.encode(), "text", cat="clean", clean=True); u = b.unit(rel, "doc")
        for w in ("Paracetamol", "ICD-10", "LOINC", "g/dL", "mg/dL", "1-0-1", "Haemoglobin", "Parkinson's disease", "Addison's disease"):
            if w.lower() in t.lower(): pv(u, w, "context")

    # ---- misc: hidden leakage, malformed, unsupported, canaries ----
    p0 = pts[0]; nm0 = full(p0)
    b.add("misc/empty_export.csv", b"", "csv", cat="misc", expect="either"); b.unit("misc/empty_export.csv", "doc")
    tj = json.dumps({"visits": [{"patient_name": nm0, "phone": p0["phone"], "notes": "BP 120/80 follow up"}]}, indent=1)
    b.add("misc/truncated_opd.json", tj[: int(len(tj) * 0.7)].encode(), "json", cat="misc", expect="either")
    u = b.unit("misc/truncated_opd.json", "doc", p0, "none"); u["entities"].append(e_name("PATIENT_NAME", nm0, [p0["f"], p0["l"]], p0))
    cb = b"Patient: " + nm0.encode() + b"\n\xff\xfe\x00\x80\x81 garbled"; cb += b"!" if len(cb) % 2 == 0 else b""
    b.add("misc/corrupt_bytes_note.txt", cb, "text", cat="misc", expect="either"); u = b.unit("misc/corrupt_bytes_note.txt", "doc", p0, "none"); u["entities"].append(e_name("PATIENT_NAME", nm0, [p0["f"], p0["l"]], p0))
    pdf = f"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\nBT (Patient: {nm0} Phone: {p0['phone']}) Tj ET\n%%EOF".encode()
    b.add("misc/scanned_discharge.pdf", pdf, "pdf", cat="misc", expect="either"); u = b.unit("misc/scanned_discharge.pdf", "doc", p0, "none")
    u["entities"] += [e_name("PATIENT_NAME", nm0, [p0["f"], p0["l"]], p0), e_dig("PHONE", p0["phone"], p0["phone"], p0)]
    b.add("misc/photo_rx.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + bytes(r.getrandbits(8) for _ in range(300)), "jpg", cat="misc", expect="either"); b.unit("misc/photo_rx.jpg", "doc")
    xml = f"<ClinicalDocument><recordTarget><name>{nm0}</name><telecom value=\"tel:{p0['phone']}\"/></recordTarget></ClinicalDocument>"
    b.add("misc/hl7_cda_discharge.xml", xml.encode(), "xml", cat="misc", expect="either"); u = b.unit("misc/hl7_cda_discharge.xml", "doc", p0, "none")
    u["entities"] += [e_name("PATIENT_NAME", nm0, [p0["f"], p0["l"]], p0), e_dig("PHONE", p0["phone"], p0["phone"], p0)]
    deep = {"patient_note": nm0}
    for _ in range(150): deep = {"n": deep}
    b.add("misc/deep_export.json", json.dumps(deep).encode(), "json", cat="misc", expect="either"); u = b.unit("misc/deep_export.json", "doc", p0, "none")
    u["entities"].append(e_name("PATIENT_NAME", nm0, [p0["f"], p0["l"]], p0))
    p1 = pts[1]; b64 = base64.b64encode(f"Patient: {full(p1)}\nPhone: {p1['phone']}\nAadhaar: {p1['aad']}".encode()).decode()
    b.add("misc/scanned_consent_form.json", json.dumps({"form": "consent", "attachment_b64": b64}).encode(), "json", cat="misc")
    u = b.unit("misc/scanned_consent_form.json", "doc", p1, "none", ["base64_attachment"])
    u["entities"] += [e_name("PATIENT_NAME", full(p1), [p1["f"], p1["l"]], p1, ch="base64"), e_dig("PHONE", p1["phone"], p1["phone"], p1, ch="base64"), e_dig("AADHAAR", p1["aad"], p1["aad"], p1, ch="base64")]
    syl = ["zor", "aw", "quil", "fea", "ther", "bhuv", "tam", "ra", "pat", "kel", "vin", "dash", "myr", "ola"]
    cn = lambda: "".join(r.choice(syl) for _ in range(3)).capitalize() + " " + "".join(r.choice(syl) for _ in range(3)).capitalize()
    can = [cn(), cn(), "7000" + digs(r, 6), "99" + digs(r, 10)]
    tickets = {"tickets": [{"id": 1, "text": f"Caller {can[0]} says report is wrong"}, {"id": 2, "text": f"Escalate {can[1]}, call back on {can[2]}"}, {"id": 3, "text": f"Aadhaar {can[3]} not matching"}]}
    b.add("misc/helpdesk_tickets.json", json.dumps(tickets, indent=1).encode(), "json", cat="misc"); u = b.unit("misc/helpdesk_tickets.json", "doc")
    for j, c in enumerate(can):
        u["entities"].append(dict(type="CANARY", surface=c, person=f"CANARY-{j}", role="patient", script="latin", channel="content", match="text", key=c.lower(), critical=True, canary_id=f"CANARY-{j}"))

    # ---- write dataset ----
    out = Path(out); shutil.rmtree(out, ignore_errors=True)
    for rel, data in b.blobs.items():
        q = out / "input" / rel; q.parent.mkdir(parents=True, exist_ok=True); q.write_bytes(data)
    req = sum(1 for f in b.files.values() for u in f["units"].values() if u["link"] == "required")
    amb = sum(1 for f in b.files.values() for u in f["units"].values() if u["link"] == "ambiguous")
    truth = dict(schema="raksha-truth/1", generator_version="gen-1.0", seed=str(seed), profile="custom", chaos=bool(unseen), ref_date=REF.isoformat(),
        files=dict(sorted(b.files.items())),
        patients={p["pt"]: dict(rid=p["rid"], pid=p["pid"], hospitals=p["hs"], uhids={k: [v] for k, v in p["uhid"].items()},
                                traps=[t for t, ix in (("homonym", [2, 3, 10, 11]), ("lang", lang), ("frag", frag), ("meaning", meaning), ("reid", reid)) if pts.index(p) in ix]) for p in pts},
        traps=dict(language=[pts[i]["pt"] for i in lang], fragmented=[pts[i]["pt"] for i in frag], meaning=[pts[i]["pt"] for i in meaning],
                   reidentification=[pts[i]["pt"] for i in reid], homonym_pairs=[[pts[2]["pt"], pts[3]["pt"]], [pts[10]["pt"], pts[11]["pt"]]]),
        linkability=dict(required_units=req, ambiguous_units=amb), canaries=[f"CANARY-{j}" for j in range(4)])
    (out / "truth").mkdir(parents=True); (out / "truth" / "truth.json").write_text(json.dumps(truth, indent=1, ensure_ascii=False), encoding="utf-8")
    # attacker knowledge: registry of patients + non-patients, known facts, decoys
    reg = []
    def reg_row(p, rid, cont):
        return [rid, full(p), p["rt"], f"{p['rf']} {p['l']}", p["g"], age_at(p["dob"], REF), p["house"], p["moh"] if r.random() < .6 else "", p["vill"], p["teh"], p["dist"], p["pin"],
                p["phone"] if cont else "", f"{p['f'].lower()}{r.randint(1, 99)}@mail.example" if cont and r.random() < .3 else "", p["aad"][-4:] if cont else ""]
    for p in pts: reg.append(reg_row(p, p["rid"], r.random() < .6))
    nonp = []
    for j in range(3 * n):
        q = mk_person(r, P); q["pid"] = f"X{j}"; rid = f"UPV{r.randint(0, 99) * 100000 + 90000 + j:07d}"; nonp.append((q, rid)); reg.append(reg_row(q, rid, r.random() < .6))
    r.shuffle(reg); (out / "attacker").mkdir()
    with open(out / "attacker" / "registry.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh); w.writerow(["rid", "name", "relation", "relative_name", "gender", "age", "house_no", "mohalla", "village", "tehsil", "district", "pin", "phone", "email", "aadhaar_last4"]); w.writerows(reg)
    facts = []
    for i, p in enumerate(pts):
        if i in reid or r.random() < .3:
            f_ = dict(rid=p["rid"], visit_dates=[p["adm"].isoformat()], hospital=H[p["hk"]][0], length_of_stay=p["los"])
            if i in reid or r.random() < .5: f_["condition_hint"] = p["dx"][0]
            facts.append(f_)
    for q, rid in nonp[:max(4, n // 15)]: facts.append(dict(rid=rid, visit_dates=[(dt.date(2026, 1, 5) + D(days=r.randint(0, 290))).isoformat()], hospital=H[r.choice(list(H))][0]))
    (out / "attacker" / "known_facts.jsonl").write_text("\n".join(json.dumps(x) for x in facts) + "\n", encoding="utf-8")
    (out / "dataset_manifest.json").write_text(json.dumps(dict(schema="raksha-dataset/1", generator_version="gen-1.0", profile="custom", chaos=bool(unseen), ref_date=REF.isoformat(),
        seed_sha256=hashlib.sha256(str(seed).encode()).hexdigest(), counts=dict(files=len(b.files), patients=n, population=len(reg), required_link_units=req, ambiguous_link_units=amb)), indent=1))
    return len(b.files), n, req, amb

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--patients", type=int, default=120); ap.add_argument("--unseen", action="store_true")
    a = ap.parse_args(); f, n, req, amb = build(a.out, a.seed, a.patients, a.unseen)
    print(f"{a.out}: files={f} patients={n} required_units={req} ambiguous_units={amb} unseen={a.unseen}")
