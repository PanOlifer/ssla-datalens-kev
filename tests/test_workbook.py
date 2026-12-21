"""Проверка локальной структуры JSON и контрольных срезов. Для облака нужна отдельная приёмка."""
import unittest
import json
import csv
from pathlib import Path
from datetime import date
from itertools import combinations

ROOT = Path(__file__).resolve().parents[1] / 'Решение'


class TestImport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((ROOT / "SSLA_KEV_DataLens.json").read_text(encoding="utf-8"))
        cls.entries = doc["export"]["entries"]
        cls.tab = cls.entries["dash"]["0"]["dash"]["data"]["tabs"][0]
        cls.ds = cls.entries["dataset"]["5"]["dataset"]
        cls.fields = {f["guid"]: f for f in cls.ds["result_schema"]}
        cls.widgets = cls.entries["widget"]
        with (ROOT / 'KEV_DataLens.csv').open(encoding="utf-8-sig", newline="") as fp:
            cls.rows = list(csv.DictReader(fp))

    def test_entry_names(self):
        # Правило для имён объектов из формы импорта DataLens.
        outer = "A-Za-zА-Яа-яЁё0-9_@()%"
        inner = outer + ".,:;'|–—−$*& -"
        for scope, objects in self.entries.items():
            for obj in objects.values():
                name = obj[scope]["name"]
                self.assertRegex(name, f"^[{outer}](?:[{inner}]*[{outer}])?$")

    def test_file_fields(self):
        src, = self.ds['sources']
        file, = self.entries['connection'][src['connection_id']]['connection']['sources']
        self.assertEqual(file['title'], 'KEV_DataLens.csv')
        self.assertEqual(file['id'], src['parameters']['origin_source_id'])
        keys = [field['name'] for field in src['raw_schema']]
        self.assertEqual(keys, list(self.rows[0]))
        self.assertEqual(len(keys), 9)
        self.assertEqual(len(self.rows), len({r['cve_id'] for r in self.rows}))
        for r in self.rows:
            start, end = [date.fromisoformat(r[f]) for f in ('added_date', 'due_date')]
            self.assertEqual(int(r['window_days']), (end-start).days)
            self.assertEqual(int(r['added_year']), start.year)
            self.assertEqual(date.fromisoformat(r['added_month']),start.replace(day=1))
        self.assertEqual(len(self.fields), 14)
        for link in self.ds['result_schema_aux']['inter_dependencies']['deps']:
            f = self.fields[link['dep_field_id']]
            resolved = f['guid_formula']
            for guid in link['ref_field_ids']:
                resolved = resolved.replace('['+guid+']','['+self.fields[guid]['title']+']')
            self.assertEqual(resolved, f['formula'])

    def test_widgets(self):
        self.assertEqual(len(self.widgets),4)
        ids = {i['data']['tabs'][0]['chartId'] for i in self.tab['items'] if i['type']=='widget'}
        self.assertEqual(set(self.widgets), ids)
        for i, widget in self.widgets.items():
            shared = widget['widget']['data']['shared']
            self.assertEqual(shared['datasetsIds'],['5'])
            if shared['visualization']['id'] == 'donut':
                slots = {p['id']: p['items'] for p in shared['visualization']['placeholders']}
                self.assertFalse(slots['dimensions'])
                self.assertEqual([f['title'] for f in slots['colors']], ['Статус ransomware'])
                self.assertEqual([f['title'] for f in slots['measures']], ['Количество CVE'])
            dims = []
            for part in shared['visualization']['placeholders']:
                for field in part['items']:
                    model = self.fields[field['guid']]
                    self.assertEqual(model['formula'],field['formula'])
                    self.assertEqual(field['datasetId'],'5')
                    dims.append(model['title'])
            self.assertEqual(dims, [['added_month','vendor','Статус ransomware','Категория срока'][int(i)-1],'Количество CVE'])
        layout = self.tab['layout']
        self.assertEqual({box['i'] for box in layout},{i['id'] for i in self.tab['items']})
        for box in layout:
            self.assertTrue(0 <= box['x'] < box['x']+box['w'] <=36)
        for a,b in combinations(layout,2):
            self.assertTrue(any(i['x']+i['w']<=j['x'] or i['y']+i['h']<=j['y'] for i,j in [(a,b),(b,a)]))

    def test_selectors(self):
        group, = [i['data']['group'] for i in self.tab['items'] if i['type']=='group_control']
        y,v,p = group
        for selector,name in [(y,'added_year'),(v,'vendor')]:
            self.assertEqual(self.fields[selector['source']['datasetFieldId']]['title'],name)
        key = p['source']['fieldName']
        param, = [f for f in self.fields.values() if f['calc_mode']=='parameter']
        self.assertEqual(key,param['title'])
        self.assertEqual(int(p['defaults'][key]),param['default_value'])
        self.assertEqual([int(a['value']) for a in p['source']['acceptableValues']],[7,14,21,30])
        ignores = {(e['from'],e['to']) for e in self.tab['connections'] if e['kind']=='ignore'}
        links={i['data']['tabs'][0]['chartId']:i['data']['tabs'][0]['id'] for i in self.tab['items'] if i['type']=='widget'}
        for item,expected in [(p,{'4'}),(y,set(links)),(v,set(links))]:
            self.assertEqual({k for k,t in links.items() if (item['id'],t) not in ignores},expected)

    def test_control_slices(self):
        for year,vendor,total,known,windows in [
            ('','',1861,366,[263,572,1597,1599]),
            ('2026','',377,30,[227,333,377,377]),
            ('2026','Microsoft',46,5,[15,35,46,46]),
            ('2026','Cisco',24,2,[20,23,24,24])]:
            sub = [r for r in self.rows if (not year or r['added_year']==year)
                   and (not vendor or r['vendor']==vendor)]
            self.assertEqual(len(sub),total)
            self.assertEqual(sum(r['ransomware_status']=='Known' for r in sub),known)
            self.assertEqual([sum(int(r['window_days'])<=w for r in sub) for w in (7,14,21,30)],windows)


if __name__ == '__main__':
    unittest.main()
