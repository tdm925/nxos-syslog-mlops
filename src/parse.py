import json,re,sys,csv
d=json.load(open(sys.argv[1]))
rows=[];fails=[]
head=re.compile(r'^([A-Za-z0-9_\-\.#]+?)-(\d)-([A-Za-z0-9_\-\.]+)\s*:?\s*(.*)$')
for src,t in d['raw'].items():
    for b in re.split(r'\n\s*Error Message\s+',t)[1:]:
        m=re.search(r'\n\s*Explanation\s+([\s\S]*?)\n\s*Recommended Action\s+([\s\S]*?)(?:\n\s*\n|$)',b)
        first=b.split('\n',1)[0].strip()
        h=head.match(first)
        if not (h and m): fails.append((src,first[:120])); continue
        cl=lambda s:re.sub(r'\s+',' ',s).strip()
        rows.append(dict(source=src,facility=h[1],severity=int(h[2]),mnemonic=h[3],
            code=f"{h[1]}-{h[2]}-{h[3]}",message=cl(h[4]),explanation=cl(m[1]),action=cl(m[2])))
print(len(rows),'rows',len(fails),'fails')
for f in fails[:8]: print(f)
json.dump(rows,open('data/nxos_syslog.json','w'),ensure_ascii=False,indent=0)
with open('data/nxos_syslog.csv','w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
