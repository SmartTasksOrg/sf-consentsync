/* sf-consentsync — C port: LWW wins + fail-closed effective + signed audit chain. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"

static const char* wins(long aLam,const char*aOrg,const char*aHash,long bLam,const char*bOrg,const char*bHash){
  if(aLam!=bLam) return aLam>bLam?"A":"B";
  int c=strcmp(aOrg,bOrg); if(c!=0) return c>0?"A":"B";
  return strcmp(aHash,bHash)>=0?"A":"B";
}

static int split_tab(char *line,char **f,int maxf){ int n=0;char*p=line;f[n++]=p;for(;*p;p++)if(*p=='\t'){*p=0;if(n<maxf)f[n++]=p+1;}return n; }
static int is_true(const char*s){ return strcmp(s,"True")==0; }

int main(int argc,char**argv){
  const char*path=argc>1?argv[1]:"../conformance/vectors.tsv";
  FILE*fp=fopen(path,"r"); if(!fp){perror("open");return 2;}
  char line[8192],prev[65]; strcpy(prev,"0000000000000000000000000000000000000000000000000000000000000000");
  int pass=0,fail=0;
  while(fgets(line,sizeof(line),fp)){
    size_t L=strlen(line); while(L&&(line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0;
    if(!L||line[0]=='#') continue;
    char*f[16]; int nf=split_tab(line,f,16);
    if(strcmp(f[0],"WINS")==0){
      const char*w=wins(atol(f[1]),f[2],f[3],atol(f[4]),f[5],f[6]);
      if(strcmp(w,f[8])==0) pass++; else {fail++; printf("WINS FAIL\n");}
    } else if(strcmp(f[0],"EFFECTIVE")==0){
      int present=is_true(f[1]),revoked=is_true(f[2]); long level=atol(f[3]),required=atol(f[6]);
      double expires=atof(f[4]),now=atof(f[5]);
      const char*reason; long outlvl=0; char ok='0';
      if(!present) reason="unknown";
      else if(revoked) reason="revoked";
      else if(expires!=0 && now>=expires) reason="expired";
      else if(level<required){ reason="insufficient_level"; outlvl=level; }
      else { reason="granted"; outlvl=level; ok='1'; }
      char lvlbuf[32]; snprintf(lvlbuf,sizeof(lvlbuf),"%ld",outlvl);
      if(ok==f[8][0]&&strcmp(reason,f[9])==0&&strcmp(lvlbuf,f[10])==0) pass++;
      else {fail++; printf("EFFECTIVE FAIL want=%s/%s/%s got=%c/%s/%s\n",f[8],f[9],f[10],ok,reason,lvlbuf);}
    } else if(strcmp(f[0],"AUDIT")==0){
      char sig[65],hash[65]; char key[256]; strncpy(key,f[1],sizeof(key)-1); key[sizeof(key)-1]=0;
      /* secret is hex -> decode to bytes */
      size_t kl=strlen(f[1])/2; unsigned char kb[128];
      for(size_t i=0;i<kl;i++){ unsigned v; sscanf(f[1]+2*i,"%2x",&v); kb[i]=(unsigned char)v; }
      hmac_sha256_hex((const char*)kb,kl,f[2],strlen(f[2]),sig);
      char cat[160]; snprintf(cat,sizeof(cat),"%s%s",prev,sig);
      sha256_hex(cat,strlen(cat),hash);
      if(strcmp(sig,f[4])==0&&strcmp(hash,f[5])==0) pass++; else {fail++; printf("AUDIT FAIL\n");}
      strcpy(prev,hash);
    }
  }
  fclose(fp);
  if(fail==0) printf("c: %d passed, 0 failed\n",pass); else printf("c: %d FAIL\n",fail);
  return fail?1:0;
}
