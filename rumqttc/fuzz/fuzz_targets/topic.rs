#![no_main]
//! Topic helpers never panic, and a valid topic without wildcards matches itself.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str)| {
    let (topic, filter) = data;
    let _ = rumqttc::mqttbytes::valid_filter(filter);
    let _ = rumqttc::mqttbytes::matches(topic, filter);
    let _ = rumqttc::v5::mqttbytes::matches(topic, filter);
    if rumqttc::mqttbytes::valid_topic(topic) && !topic.starts_with('$') {
        assert!(rumqttc::mqttbytes::matches(topic, topic));
        assert!(rumqttc::v5::mqttbytes::matches(topic, topic));
    }
});
