# Examine the retained TCP headers, their capture times and application events.
def payloads($d): map(select(.direction == $d and .payload_bytes > 0));
def initial_syn: .flags % 4 >= 2 and .flags % 32 < 16;
def fin: .flags % 2 == 1;
def reset: .flags % 8 >= 4;
def view($start):
  payloads("from_client") as $client
  | payloads("from_server") as $server
  | map(select(fin or reset)) as $closes
  | {
      single_connection: (map(select(initial_syn)) | length == 1),
      client_lengths: ($client | map(.payload_bytes)),
      server_lengths: ($server | map(.payload_bytes)),
      idle_payload_gap_s: (($client[-1].time_us - $client[-2].time_us)/1000000),
      preceding_client_packet_us: $client[-2].time_us,
      final_request_us: $client[-1].time_us,
      final_reply_us: $server[-1].time_us,
      idle_server_payload_packets: ([$server[] |
        select(.time_us >= $start and .time_us < $client[-1].time_us)] | length),
      first_close: ($closes[0] | {direction,fin:fin,reset:reset,time_us})
    };
.idle_start_us as $start
| {guest:(.packet_views.guest | view($start)),namespace:(.packet_views.ns | view($start)),
 application_events:(.application_events | map(.name)),host_control_packets}
