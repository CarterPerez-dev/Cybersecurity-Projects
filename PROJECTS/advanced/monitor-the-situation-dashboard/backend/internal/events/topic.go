/*
©AngelaMos | 2026
topic.go

Topics of the events, one for each kind

The names are the same everywhere: on the WebSocket, in the snapshot and in the
alert rules. Something sends every one of them, so a rule for any topic here can
fire.

Key exports:
  Topic - Type of a topic, with IsValid()
  AllTopics - What a browser gets if it does not ask for certain topics

Connects to:
  event.go - Topic is a field of every event
  handler.go (ws) - reads the topics that a browser asks for
  handler.go (alerts) - refuses a rule with an unknown topic
  lifecycle.ts - subscribes to all topics
*/

package events

import "slices"

type Topic string

const (
	TopicHeartbeat        Topic = "heartbeat"
	TopicScanFirehose     Topic = "scan_firehose"
	TopicInternetOutage   Topic = "internet_outage"
	TopicBGPHijack        Topic = "bgp_hijack"
	TopicCVENew           Topic = "cve_new"
	TopicKEVAdded         Topic = "kev_added"
	TopicRansomwareVictim Topic = "ransomware_victim"
	TopicCoinbasePrice    Topic = "coinbase_price"
	TopicEarthquake       Topic = "earthquake"
	TopicSpaceWeather     Topic = "space_weather"
	TopicWikipediaITN     Topic = "wiki_itn"
	TopicGDELTSpike       Topic = "gdelt_spike"
	TopicISSPosition      Topic = "iss_position"
)

func (t Topic) String() string { return string(t) }

func (t Topic) IsValid() bool { return slices.Contains(AllTopics(), t) }

func AllTopics() []Topic {
	return []Topic{
		TopicHeartbeat,
		TopicScanFirehose,
		TopicInternetOutage,
		TopicBGPHijack,
		TopicCVENew,
		TopicKEVAdded,
		TopicRansomwareVictim,
		TopicCoinbasePrice,
		TopicEarthquake,
		TopicSpaceWeather,
		TopicWikipediaITN,
		TopicGDELTSpike,
		TopicISSPosition,
	}
}
