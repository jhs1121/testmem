from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def iso_ms(value:Any)->str:
    try:number=float(value)
    except (TypeError,ValueError):return ''
    if number>10_000_000_000:number/=1000
    try:return datetime.fromtimestamp(number,tz=timezone.utc).isoformat()
    except (OSError,OverflowError,ValueError):return ''


def parse_android_usage_xml(path:Path,source:str,max_rows:int=20000)->list[dict[str,Any]]:
    rows=[]
    try:root=ET.parse(path).getroot()
    except Exception:return rows
    lower_name=path.name.lower()
    def walk(elem: ET.Element, package_context: str = "", uid_context: str = "") -> None:
        if len(rows) >= max_rows:
            return
        attrs={str(k):str(v) for k,v in elem.attrib.items()}
        tag=elem.tag.split('}')[-1].lower()
        package=attrs.get('n') or attrs.get('name') or attrs.get('package') or attrs.get('pkg') or ''
        if tag in {'pkg','package'} and package:
            package_context=package
        uid=(attrs.get('n') if tag == 'uid' else attrs.get('uid') or attrs.get('u')) or uid_context
        if attrs:
            if tag in {'pkg','package'} and 'appops' in lower_name:
                rows.append({'record_type':'android_appops_package','source_file':source,'package':package,'uid':uid,'raw_attributes':attrs,'manual_next_step':'Android appops package node. Child op rows expose operation names plus timestamps/durations/reject flags; correlate package uid with packages.xml for attribution.'})
            elif tag in {'op','operation'}:
                rows.append({'record_type':'android_appops_operation','source_file':source,'package':package_context,'uid':uid,'operation':attrs.get('n') or attrs.get('name') or '', 'timestamp_utc':iso_ms(attrs.get('t') or attrs.get('time')),'reject_timestamp_utc':iso_ms(attrs.get('r')),'duration_ms':attrs.get('d') or attrs.get('dur') or '', 'mode':attrs.get('m') or attrs.get('mode') or '', 'raw_attributes':attrs,'manual_next_step':'Android appops operation row. n is the permission/op, t/r are usually millisecond timestamps, d duration, m mode; parent package/uid context is preserved, but validate joins manually when nested uid/package nodes vary.'})
            elif tag in {'comp','activity','event'} or 'usage' in lower_name and (attrs.get('time') or attrs.get('t')):
                rows.append({'record_type':'android_usage_event_xml','source_file':source,'xml_tag':tag,'package':package_context or package or attrs.get('pn') or attrs.get('p') or '','class_name':attrs.get('cls') or attrs.get('class') or attrs.get('cn') or '','event_type':attrs.get('type') or attrs.get('tp') or attrs.get('event') or '','timestamp_utc':iso_ms(attrs.get('time') or attrs.get('t')),'raw_attributes':attrs,'manual_next_step':'Android usage-stats XML event row. Attribute names vary by Android version; preserve parent package, class/type and exact raw attributes because binary modern usagestats files may need version-specific parsing.'})
        for child in list(elem):
            walk(child, package_context, uid)
    walk(root)
    return rows


def parse_android_usage_file(path:Path,source:str)->list[dict[str,Any]]:
    lower=path.name.lower()
    if lower=='appops.xml' or 'usage' in lower and lower.endswith('.xml') or lower in {'usage-history.xml','usage-stats.xml'}:
        return parse_android_usage_xml(path,source)
    return []
