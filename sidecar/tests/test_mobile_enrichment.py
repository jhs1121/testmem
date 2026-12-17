import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from macdfir_sidecar.geointel import enrich_location_row
from macdfir_sidecar.leapp import flatten_cached_json
from macdfir_sidecar.mobile_apps import carve_printable_text, parse_mobile_analytics_events, parse_x_dmv2_database


class MobileEnrichmentTest(unittest.TestCase):
    def test_geointel_identifies_nearest_airport(self):
        row = enrich_location_row({"Latitude": "40.81182098", "Longitude": "-73.07979583"})
        self.assertIn("Mac Arthur", row["nearest_airport_name"])
        self.assertEqual(row["nearest_airport_iata"], "ISP")
        self.assertLess(row["nearest_airport_distance_km"], 5)

    def test_leapp_json_flattens_geolocation(self):
        rows, locations = flatten_cached_json({"response": {"venue": {"location": {"lat": 40.1, "lng": -73.2}}}}, "x.json")
        self.assertTrue(rows)
        self.assertEqual(locations[0]["coordinate_pair_spaced"], "40.1, -73.2")

    def test_carved_mobile_analytics_events(self):
        payload = b'prefix{"query":"fun festive sweater","title":"Fun festive sweater","eventTime":"2025-12-11T18:43:26.729Z"}suffix'
        carved = []
        for hit in carve_printable_text(payload):
            hit["database"] = "app.sqlite"
            hit["source"] = "wal"
            carved.append(hit)
        events = parse_mobile_analytics_events(carved)
        self.assertTrue(any(row.get("query") == "fun festive sweater" for row in events))

    def test_x_dmv2_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "account-dmv2.db"
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE dm_entry(entry_id TEXT, conversation_id TEXT, sequence_number INTEGER, timestamp INTEGER, entry_type TEXT, sender_id INTEGER, plain_text TEXT, message_status TEXT)")
            conn.execute("CREATE TABLE dm_mark_read_event(event_sequence_number INTEGER, conversation_id TEXT, timestamp INTEGER, seen_until_sequence_number INTEGER)")
            conn.execute("INSERT INTO dm_entry VALUES('id','conv',10,1765500054490,'message',1,'phone +18024954197','Sent')")
            conn.execute("INSERT INTO dm_mark_read_event VALUES(11,'conv',1765500054490,10)")
            conn.commit()
            conn.close()
            rows = parse_x_dmv2_database(path, "account-dmv2.db")
        self.assertEqual(len([row for row in rows if row["record_type"] == "x_dm_message"]), 1)
        receipt = next(row for row in rows if row["record_type"] == "x_dm_read_receipt")
        self.assertEqual(receipt["message_timestamp_utc"], "2025-12-12T00:40:54.490000+00:00")


if __name__ == "__main__":
    unittest.main()
