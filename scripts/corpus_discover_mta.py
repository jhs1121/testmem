import re,json,concurrent.futures,urllib.request,urllib.parse,time
base='https://malware-traffic-analysis.net/'
s=urllib.request.urlopen(base+'training-exercises.html',timeout=30).read().decode('utf-8','replace')
links=[]
for x in re.findall(r'href=["\']([^"\']+)["\']',s,re.I):
    if re.fullmatch(r'20\d\d/\d\d/\d\d/index\d*\.html',x) and x not in links:links.append(x)
print('pages',len(links))
def fetch(rel):
    url=urllib.parse.urljoin(base,rel)
    try:
        data=urllib.request.urlopen(url,timeout=30).read().decode('utf-8','replace')
        title=''
        m=re.search(r'<title[^>]*>(.*?)</title>',data,re.I|re.S)
        if m:title=re.sub(r'\s+',' ',re.sub('<[^>]+>','',m.group(1))).strip()
        h=re.search(r'<h1[^>]*>(.*?)</h1>',data,re.I|re.S)
        if h:title=re.sub(r'\s+',' ',re.sub('<[^>]+>','',h.group(1))).strip() or title
        files=[]
        for link in re.findall(r'href=["\']([^"\']+)["\']',data,re.I):
            low=link.lower()
            if any(z in low for z in ['.pcap.zip','.pcapng.zip','.zip','.pcap','.pcapng','.7z']):
                files.append(urllib.parse.urljoin(url,link))
        text=re.sub(r'<script.*?</script>|<style.*?</style>',' ',data,flags=re.I|re.S)
        excerpt=re.sub(r'\s+',' ',re.sub('<[^>]+>',' ',text)).strip()[:1200]
        return {'source':'malware-traffic-analysis','page':url,'title':title,'files':sorted(set(files)),'excerpt':excerpt}
    except Exception as e:return {'source':'malware-traffic-analysis','page':url,'error':str(e),'files':[]}
rows=[]
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for row in ex.map(fetch,links):rows.append(row)
out={'source':'malware-traffic-analysis','training_page':base+'training-exercises.html','exercise_count':len(rows),'file_count':sum(len(r['files']) for r in rows),'exercises':rows}
path='/home/ubuntu/repos/macdfir/corpus/manifests/malware_traffic_analysis_exercises.json'
open(path,'w').write(json.dumps(out,ensure_ascii=False,indent=2))
print('saved',len(rows),sum(len(r['files']) for r in rows))
print(rows[0]['title'],rows[0]['files'][:3])
