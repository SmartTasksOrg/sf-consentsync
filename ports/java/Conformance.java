// sf-consentsync — Java port: LWW wins + fail-closed effective + signed audit chain.
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class Conformance {
    static final String GENESIS = "0".repeat(64);
    static byte[] unhex(String s){ byte[] b=new byte[s.length()/2]; for(int i=0;i<b.length;i++) b[i]=(byte)Integer.parseInt(s.substring(2*i,2*i+2),16); return b; }
    static String hex(byte[] b){ StringBuilder sb=new StringBuilder(); for(byte x:b) sb.append(String.format("%02x",x)); return sb.toString(); }
    static String hmacHex(String kHex,String m)throws Exception{ Mac mac=Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(unhex(kHex),"HmacSHA256")); return hex(mac.doFinal(m.getBytes(StandardCharsets.UTF_8))); }
    static String sha256Hex(String s)throws Exception{ return hex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8))); }
    static boolean b(String s){ return s.equals("True"); }

    static String wins(int aLam,String aOrg,String aHash,int bLam,String bOrg,String bHash){
        if(aLam!=bLam) return aLam>bLam?"A":"B";
        if(!aOrg.equals(bOrg)) return aOrg.compareTo(bOrg)>0?"A":"B";
        return aHash.compareTo(bHash)>=0?"A":"B";
    }
    static String[] effective(boolean present,boolean revoked,int level,double expires,double now,int required){
        if(!present) return new String[]{"0","unknown","0"};
        if(revoked) return new String[]{"0","revoked","0"};
        if(expires!=0 && now>=expires) return new String[]{"0","expired","0"};
        if(level<required) return new String[]{"0","insufficient_level",String.valueOf(level)};
        return new String[]{"1","granted",String.valueOf(level)};
    }

    public static void main(String[] a) throws Exception {
        Path path=Paths.get(System.getProperty("user.dir"),"..","conformance","vectors.tsv");
        int pass=0,fail=0; String prev=GENESIS;
        for(String line: Files.readAllLines(path)){
            if(line.isEmpty()||line.startsWith("#")) continue;
            String[] f=line.split("\t",-1);
            if(f[0].equals("WINS")){
                String w=wins(Integer.parseInt(f[1]),f[2],f[3],Integer.parseInt(f[4]),f[5],f[6]);
                if(w.equals(f[8])) pass++; else { fail++; System.out.println("WINS FAIL want="+f[8]+" got="+w); }
            } else if(f[0].equals("EFFECTIVE")){
                String[] r=effective(b(f[1]),b(f[2]),Integer.parseInt(f[3]),Double.parseDouble(f[4]),Double.parseDouble(f[5]),Integer.parseInt(f[6]));
                if(r[0].equals(f[8])&&r[1].equals(f[9])&&r[2].equals(f[10])) pass++;
                else { fail++; System.out.println("EFFECTIVE FAIL want="+f[8]+"/"+f[9]+"/"+f[10]+" got="+r[0]+"/"+r[1]+"/"+r[2]); }
            } else if(f[0].equals("AUDIT")){
                String sig=hmacHex(f[1],f[2]); String hash=sha256Hex(prev+sig);
                if(sig.equals(f[4])&&hash.equals(f[5])) pass++; else { fail++; System.out.println("AUDIT FAIL"); }
                prev=hash;
            }
        }
        System.out.println("java: "+pass+" passed, "+fail+" failed");
        System.exit(fail>0?1:0);
    }
}
