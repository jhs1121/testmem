import subprocess,json,time,sys
from urllib.parse import urlencode
queries=[
 'forensics ctf challenges',
 'dfir ctf forensics',
 'memory forensics challenge',
 'pcap forensics ctf',
 'disk image forensics ctf',
 'android forensics dataset',
 'ios forensics dataset',
 'malware traffic analysis pcap',
 'ctf archive forensics',
 'digital forensics challenge dataset',
]
out={}
errors=[]
for q in queries:
    try:
        r=subprocess.run(['curl','-sS','-L','--max-time','30','https://api.github.com/search/repositories?'+urlencode({'q':q,'sort':'stars','order':'desc','per_page':50})],capture_output=True,text=True,timeout=60)
        if r.returncode:
            errors.append({'query':q,'error':r.stderr[-500:]});continue
        data=json.loads(r.stdout)
        for item in data.get('items',[]):
            name=item['full_name']
            row=out.setdefault(name,{})
            row.update({
              'full_name':name,'url':item.get('html_url'),'description':item.get('description'),
              'stars':item.get('stargazers_count'),'forks':item.get('forks_count'),'size_kb':item.get('size'),
              'updated_at':item.get('updated_at'),'default_branch':item.get('default_branch'),
              'topics':item.get('topics') or [],'language':item.get('language'),
            })
            row.setdefault('matched_queries',[])
            if q not in row['matched_queries']:row['matched_queries'].append(q)
        print(q,len(data.get('items',[])),flush=True)
    except Exception as e:errors.append({'query':q,'error':str(e)})
    time.sleep(1)
rows=sorted(out.values(),key=lambda x:(x.get('stars') or 0),reverse=True)
manifest={'source':'github-search-api','queries':queries,'repository_count':len(rows),'repositories':rows,'errors':errors}
path='/home/ubuntu/repos/macdfir/corpus/manifests/github_forensics_discovery.json'
open(path,'w').write(json.dumps(manifest,ensure_ascii=False,indent=2))
print('saved',path,len(rows),'errors',len(errors))
for r in rows[:30]:print(r['stars'],r['full_name'],str(r.get('description'))[:80])
