package ipgeolocation

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The two responses below are real /v3/ipgeo answers, copied unchanged from
// the API samples on ipgeolocation.io, which were refreshed from the live API
// on 21 December 2026.

// apiResponseWithSecurity answers GET /v3/ipgeo?ip=145.223.7.7&include=security.
const apiResponseWithSecurity = `{
	"ip": "145.223.7.7",
	"security": {
		"threat_score": 90,
		"is_tor": false,
		"is_proxy": true,
		"proxy_provider_names": [
			"FlashProxy",
			"ProxyScrape",
			"Proxy-Store",
			"SpyderProxy",
			"FleetProxy",
			"ProxyEmpire",
			"Databay",
			"Oxy Labs",
			"Proxy4u",
			"Byteful",
			"RichProxies",
			"LokiProxy",
			"711Proxy",
			"RainProxy",
			"Novada",
			"ProxyCC",
			"BestProxy",
			"ProxyShare",
			"DataImpulse"
		],
		"proxy_confidence_score": 99,
		"proxy_last_seen": "2026-12-19",
		"proxy_days_seen_30d": 29,
		"proxy_days_seen_7d": 6,
		"proxy_provider_count_30d": 18,
		"is_residential_proxy": true,
		"is_vpn": true,
		"vpn_provider_names": [],
		"vpn_confidence_score": 99,
		"vpn_last_seen": "",
		"is_relay": false,
		"relay_provider_name": "",
		"is_anonymous": true,
		"is_known_attacker": true,
		"is_bot": false,
		"bot_confidence_score": 0,
		"bot_operator_name": "",
		"bot_type": "",
		"is_known_good_bot": false,
		"bot_last_seen": "",
		"is_spam": true,
		"is_cloud_provider": true,
		"cloud_provider_name": "Brander Group Inc.",
		"is_corporate_gateway": false,
		"corporate_gateway_type": "",
		"corporate_gateway_provider_name": ""
	},
	"location": {
		"continent_code": "NA",
		"continent_name": "North America",
		"country_code2": "US",
		"country_code3": "USA",
		"country_name": "United States",
		"country_name_official": "United States of America",
		"country_capital": "Washington, D.C.",
		"state_prov": "Nebraska",
		"state_code": "US-NE",
		"district": "Douglas County",
		"city": "Omaha",
		"zipcode": "68102",
		"latitude": "41.26068",
		"longitude": "-95.94026",
		"is_eu": false,
		"country_flag": "https://ipgeolocation.io/static/flags/us_64.png",
		"geoname_id": "5080421",
		"country_emoji": "🇺🇸"
	},
	"country_metadata": {
		"calling_code": "+1",
		"tld": ".us",
		"languages": [
			"en-US",
			"es-US",
			"haw",
			"fr"
		]
	},
	"network": {
		"connection_type": "",
		"route": "145.223.7.0/24",
		"is_anycast": false,
		"is_cdn": false,
		"cdn_provider_name": ""
	},
	"currency": {
		"code": "USD",
		"name": "US Dollar",
		"symbol": "$"
	},
	"asn": {
		"as_number": "AS209854",
		"organization": "Cyberzone S.A.",
		"country": "PA",
		"type": "HOSTING",
		"domain": "",
		"date_allocated": "2018-11-21",
		"rir": "RIPE"
	},
	"company": {
		"name": "Brander Group Inc.",
		"type": "BUSINESS",
		"domain": "brandergroup.net"
	},
	"time_zone": {
		"name": "America/Chicago",
		"offset": -6,
		"offset_with_dst": -6,
		"current_time": "2026-12-21 12:37:47.476-0600",
		"current_time_unix": 1797878267.476,
		"current_tz_abbreviation": "CST",
		"current_tz_full_name": "Central Standard Time",
		"standard_tz_abbreviation": "CST",
		"standard_tz_full_name": "Central Standard Time",
		"is_dst": false,
		"dst_savings": 0,
		"dst_exists": true,
		"dst_tz_abbreviation": "CDT",
		"dst_tz_full_name": "Central Daylight Time",
		"dst_start": {
			"utc_time": "2027-03-14 TIME 08:00",
			"duration": "+1.00H",
			"gap": true,
			"date_time_after": "2027-03-14 TIME 03:00",
			"date_time_before": "2027-03-14 TIME 02:00",
			"overlap": false
		},
		"dst_end": {
			"utc_time": "2027-11-07 TIME 07:00",
			"duration": "-1.00H",
			"gap": false,
			"date_time_after": "2027-11-07 TIME 01:00",
			"date_time_before": "2027-11-07 TIME 02:00",
			"overlap": true
		}
	}
}`

// apiResponseMobile answers
// GET /v3/ipgeo?ip=2607:fb91:16c6:8860:e531:2d1d:4944:6c7c on a paid plan.
const apiResponseMobile = `{
	"ip": "2607:fb91:16c6:8860:e531:2d1d:4944:6c7c",
	"location": {
		"continent_code": "NA",
		"continent_name": "North America",
		"country_code2": "US",
		"country_code3": "USA",
		"country_name": "United States",
		"country_name_official": "United States of America",
		"country_capital": "Washington, D.C.",
		"state_prov": "Ohio",
		"state_code": "US-OH",
		"district": "Franklin County",
		"city": "Columbus",
		"zipcode": "43215",
		"latitude": "39.96199",
		"longitude": "-83.00275",
		"is_eu": false,
		"country_flag": "https://ipgeolocation.io/static/flags/us_64.png",
		"geoname_id": "4516394",
		"country_emoji": "🇺🇸"
	},
	"country_metadata": {
		"calling_code": "+1",
		"tld": ".us",
		"languages": [
			"en-US",
			"es-US",
			"haw",
			"fr"
		]
	},
	"network": {
		"connection_type": "Mobile",
		"route": "2607:fb91:1600::/40",
		"is_anycast": false,
		"is_cdn": false,
		"cdn_provider_name": ""
	},
	"currency": {
		"code": "USD",
		"name": "US Dollar",
		"symbol": "$"
	},
	"asn": {
		"as_number": "AS21928",
		"organization": "T-Mobile USA, Inc.",
		"country": "US",
		"type": "ISP",
		"domain": "t-mobile.com",
		"date_allocated": "2002-06-12",
		"rir": "ARIN"
	},
	"company": {
		"name": "T-Mobile USA, Inc.",
		"type": "ISP",
		"domain": "t-mobile.com"
	},
	"time_zone": {
		"name": "America/New_York",
		"offset": -5,
		"offset_with_dst": -5,
		"current_time": "2026-12-21 13:37:47.658-0500",
		"current_time_unix": 1797878267.658,
		"current_tz_abbreviation": "EST",
		"current_tz_full_name": "Eastern Standard Time",
		"standard_tz_abbreviation": "EST",
		"standard_tz_full_name": "Eastern Standard Time",
		"is_dst": false,
		"dst_savings": 0,
		"dst_exists": true,
		"dst_tz_abbreviation": "EDT",
		"dst_tz_full_name": "Eastern Daylight Time",
		"dst_start": {
			"utc_time": "2027-03-14 TIME 07:00",
			"duration": "+1.00H",
			"gap": true,
			"date_time_after": "2027-03-14 TIME 03:00",
			"date_time_before": "2027-03-14 TIME 02:00",
			"overlap": false
		},
		"dst_end": {
			"utc_time": "2027-11-07 TIME 06:00",
			"duration": "-1.00H",
			"gap": false,
			"date_time_after": "2027-11-07 TIME 01:00",
			"date_time_before": "2027-11-07 TIME 02:00",
			"overlap": true
		}
	}
}`

// lookupAPIResponse serves body as the API and resolves the named fields
// through the API provider, the same path a request takes in API mode.
func lookupAPIResponse(t *testing.T, body, ip string, names ...string) map[string]string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(body))
	}))
	defer server.Close()

	f := formatter{language: "en", listSeparator: ",", trueValue: "true", falseValue: "false"}
	provider, err := newAPIProvider(server.URL, "test-key", "security", "", time.Second, f, newLogger("error", "test"))
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	known := catalog()
	defs := make([]fieldDef, 0, len(names))
	for _, n := range names {
		def, ok := known[n]
		if !ok {
			t.Fatalf("field %q is missing from the catalog", n)
		}
		defs = append(defs, def)
	}

	values, found, err := provider.lookup(context.Background(), net.ParseIP(ip), defs)
	if err != nil || !found {
		t.Fatalf("lookup: found=%v err=%v", found, err)
	}
	return values
}

func TestAPIProviderNames(t *testing.T) {
	got := lookupAPIResponse(t, apiResponseWithSecurity, "145.223.7.7",
		"cloud_provider", "proxy_provider", "vpn_provider", "relay_provider")

	want := map[string]string{
		"cloud_provider": "Brander Group Inc.",
		"proxy_provider": "FlashProxy,ProxyScrape,Proxy-Store,SpyderProxy,FleetProxy,ProxyEmpire,Databay,Oxy Labs,Proxy4u," +
			"Byteful,RichProxies,LokiProxy,711Proxy,RainProxy,Novada,ProxyCC,BestProxy,ProxyShare,DataImpulse",
		// The API names no VPN or relay provider for this address.
		"vpn_provider":   "",
		"relay_provider": "",
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s: got %q, want %q", name, got[name], value)
		}
	}
}

// No published sample names a VPN or relay provider, so this test fills them
// in on a copy of the real response.
func TestAPIVPNAndRelayProviderNames(t *testing.T) {
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(apiResponseWithSecurity), &payload); err != nil {
		t.Fatalf("sample: %v", err)
	}
	security := payload["security"].(map[string]interface{})
	security["vpn_provider_names"] = []interface{}{"VPN One", "VPN Two"}
	security["relay_provider_name"] = "Relay One"
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	got := lookupAPIResponse(t, string(body), "145.223.7.7", "vpn_provider", "relay_provider")
	if got["vpn_provider"] != "VPN One,VPN Two" {
		t.Errorf("vpn_provider: got %q, want %q", got["vpn_provider"], "VPN One,VPN Two")
	}
	if got["relay_provider"] != "Relay One" {
		t.Errorf("relay_provider: got %q, want %q", got["relay_provider"], "Relay One")
	}
}

func TestAPIConnectionType(t *testing.T) {
	got := lookupAPIResponse(t, apiResponseMobile, "2607:fb91:16c6:8860:e531:2d1d:4944:6c7c", "connection_type")
	if got["connection_type"] != "Mobile" {
		t.Errorf("connection_type: got %q, want Mobile", got["connection_type"])
	}
}
