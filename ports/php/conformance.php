<?php
// sf-consentsync — PHP port: LWW wins + fail-closed effective + signed audit chain.
const GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";
function hmac_hex($kHex,$m){ return hash_hmac('sha256',$m,hex2bin($kHex)); }
function sha256_hex($s){ return hash('sha256',$s); }
function b($s){ return $s==='True'; }

function wins($aLam,$aOrg,$aHash,$bLam,$bOrg,$bHash){
  if($aLam!==$bLam) return $aLam>$bLam?'A':'B';
  if($aOrg!==$bOrg) return strcmp($aOrg,$bOrg)>0?'A':'B';
  return strcmp($aHash,$bHash)>=0?'A':'B';
}
function effective($present,$revoked,$level,$expires,$now,$required){
  if(!$present) return ['0','unknown','0'];
  if($revoked) return ['0','revoked','0'];
  if($expires!=0 && $now>=$expires) return ['0','expired','0'];
  if($level<$required) return ['0','insufficient_level',strval($level)];
  return ['1','granted',strval($level)];
}

$path=__DIR__.'/../conformance/vectors.tsv';
$pass=0;$fail=0;$prev=GENESIS;
foreach(explode("\n",file_get_contents($path)) as $line){
  if($line===''||$line[0]==='#') continue;
  $f=explode("\t",$line);
  if($f[0]==='WINS'){
    $w=wins(intval($f[1]),$f[2],$f[3],intval($f[4]),$f[5],$f[6]);
    if($w===$f[8]) $pass++; else { $fail++; echo "WINS FAIL\n"; }
  } elseif($f[0]==='EFFECTIVE'){
    [$ok,$reason,$lvl]=effective(b($f[1]),b($f[2]),intval($f[3]),floatval($f[4]),floatval($f[5]),intval($f[6]));
    if($ok===$f[8]&&$reason===$f[9]&&$lvl===$f[10]) $pass++;
    else { $fail++; echo "EFFECTIVE FAIL want={$f[8]}/{$f[9]}/{$f[10]} got=$ok/$reason/$lvl\n"; }
  } elseif($f[0]==='AUDIT'){
    $sig=hmac_hex($f[1],$f[2]); $hash=sha256_hex($prev.$sig);
    if($sig===$f[4]&&$hash===$f[5]) $pass++; else { $fail++; echo "AUDIT FAIL\n"; }
    $prev=$hash;
  }
}
echo "php: $pass passed, $fail failed\n";
exit($fail>0?1:0);
