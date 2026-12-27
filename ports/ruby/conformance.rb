#!/usr/bin/env ruby
# sf-consentsync — Ruby port: LWW wins + fail-closed effective + signed audit chain.
require "openssl"; require "digest"
GENESIS = "0" * 64
def hmac_hex(k, m) = OpenSSL::HMAC.hexdigest("SHA256", [k].pack("H*"), m)
def sha256_hex(s) = Digest::SHA256.hexdigest(s)
def b(s) = s == "True"

def wins(a_lam, a_org, a_hash, b_lam, b_org, b_hash)
  return a_lam > b_lam ? "A" : "B" if a_lam != b_lam
  return (a_org > b_org ? "A" : "B") if a_org != b_org
  a_hash >= b_hash ? "A" : "B"
end
def effective(present, revoked, level, expires, now, required)
  return ["0", "unknown", "0"] unless present
  return ["0", "revoked", "0"] if revoked
  return ["0", "expired", "0"] if expires != 0 && now >= expires
  return ["0", "insufficient_level", level.to_s] if level < required
  ["1", "granted", level.to_s]
end

path = File.join(__dir__, "..", "conformance", "vectors.tsv")
pass = 0; fail = 0; prev = GENESIS
File.read(path).each_line do |line|
  line = line.chomp
  next if line.empty? || line.start_with?("#")
  f = line.split("\t", -1)
  case f[0]
  when "WINS"
    w = wins(f[1].to_i, f[2], f[3], f[4].to_i, f[5], f[6])
    if w == f[8] then pass += 1 else fail += 1; warn "WINS FAIL" end
  when "EFFECTIVE"
    ok, reason, lvl = effective(b(f[1]), b(f[2]), f[3].to_i, f[4].to_f, f[5].to_f, f[6].to_i)
    if ok == f[8] && reason == f[9] && lvl == f[10] then pass += 1
    else fail += 1; warn "EFFECTIVE FAIL want=#{f[8]}/#{f[9]}/#{f[10]} got=#{ok}/#{reason}/#{lvl}" end
  when "AUDIT"
    sig = hmac_hex(f[1], f[2]); hash = sha256_hex(prev + sig)
    if sig == f[4] && hash == f[5] then pass += 1 else fail += 1; warn "AUDIT FAIL" end
    prev = hash
  end
end
puts "ruby: #{pass} passed, #{fail} failed"
exit(fail > 0 ? 1 : 0)
