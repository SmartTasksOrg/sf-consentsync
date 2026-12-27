// sf-consentsync — C++ port: LWW wins + fail-closed effective + signed audit chain.
#include <string>
#include <vector>
#include <fstream>
#include <iostream>
extern "C" {
#include "../c/sha256.h"
}

static std::string hmacHex(const std::string& kHex,const std::string& m){
  std::string kb; for(size_t i=0;i+1<kHex.size();i+=2) kb.push_back((char)std::stoi(kHex.substr(i,2),nullptr,16));
  char h[65]; hmac_sha256_hex(kb.data(), kb.size(), m.data(), m.size(), h); return h;
}
static std::string shaHex(const std::string& s){ char h[65]; sha256_hex(s.data(), s.size(), h); return h; }
static bool B(const std::string& s){ return s=="True"; }

static std::vector<std::string> tabs(const std::string& line){
  std::vector<std::string> v; std::string cur;
  for(char c: line){ if(c=='\t'){ v.push_back(cur); cur.clear(); } else cur.push_back(c); }
  v.push_back(cur); return v;
}
static std::string wins(long aL,const std::string&aO,const std::string&aH,long bL,const std::string&bO,const std::string&bH){
  if(aL!=bL) return aL>bL?"A":"B";
  if(aO!=bO) return aO>bO?"A":"B";
  return aH>=bH?"A":"B";
}

int main(int argc,char**argv){
  std::string path=argc>1?argv[1]:"../conformance/vectors.tsv";
  std::ifstream in(path); if(!in){ std::cerr<<"open fail\n"; return 2; }
  std::string line, prev(64,'0'); int pass=0,fail=0;
  while(std::getline(in,line)){
    if(!line.empty()&&line.back()=='\r') line.pop_back();
    if(line.empty()||line[0]=='#') continue;
    auto f=tabs(line);
    if(f[0]=="WINS"){
      auto w=wins(std::stol(f[1]),f[2],f[3],std::stol(f[4]),f[5],f[6]);
      if(w==f[8]) pass++; else { fail++; std::cout<<"WINS FAIL\n"; }
    } else if(f[0]=="EFFECTIVE"){
      bool present=B(f[1]),revoked=B(f[2]); long level=std::stol(f[3]),required=std::stol(f[6]);
      double expires=std::stod(f[4]),now=std::stod(f[5]);
      std::string reason,ok="0"; long outlvl=0;
      if(!present) reason="unknown";
      else if(revoked) reason="revoked";
      else if(expires!=0 && now>=expires) reason="expired";
      else if(level<required){ reason="insufficient_level"; outlvl=level; }
      else { reason="granted"; outlvl=level; ok="1"; }
      std::string lvl=std::to_string(outlvl);
      if(ok==f[8]&&reason==f[9]&&lvl==f[10]) pass++;
      else { fail++; std::cout<<"EFFECTIVE FAIL want="<<f[8]<<"/"<<f[9]<<"/"<<f[10]<<" got="<<ok<<"/"<<reason<<"/"<<lvl<<"\n"; }
    } else if(f[0]=="AUDIT"){
      auto sig=hmacHex(f[1],f[2]); auto hash=shaHex(prev+sig);
      if(sig==f[4]&&hash==f[5]) pass++; else { fail++; std::cout<<"AUDIT FAIL\n"; }
      prev=hash;
    }
  }
  std::cout<<"cpp: "<<pass<<" passed, "<<fail<<" failed\n";
  return fail?1:0;
}
