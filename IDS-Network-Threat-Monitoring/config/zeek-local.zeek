# Lines added to /opt/zeek/share/zeek/site/local.zeek
@load policy/tuning/json-logs.zeek   # write logs as JSON for the detection engine
redef ignore_checksums = T;          # required inside VMs (virtual NICs skip checksums)
