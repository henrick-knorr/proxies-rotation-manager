package security

import (
	"encoding/base64"
	"os"
	"testing"
)

func TestLoadEncryptionKeyRequiresPersistentKey(t *testing.T) {
	if _,err:=LoadEncryptionKey("","");err==nil{t.Fatal("missing key should fail")}
	key:=make([]byte,EncryptionKeySize)
	encoded:=base64.RawStdEncoding.EncodeToString(key)
	loaded,err:=LoadEncryptionKey(encoded,"")
	if err!=nil{t.Fatal(err)}
	if len(loaded)!=EncryptionKeySize{t.Fatalf("key length=%d",len(loaded))}
}

func TestLoadEncryptionKeyFromMountedFile(t *testing.T) {
	key:=make([]byte,EncryptionKeySize)
	path:=t.TempDir()+"/key"
	if err:=os.WriteFile(path,[]byte(base64.RawStdEncoding.EncodeToString(key)),0600);err!=nil{t.Fatal(err)}
	loaded,err:=LoadEncryptionKey("ignored",path)
	if err!=nil{t.Fatal(err)}
	if len(loaded)!=EncryptionKeySize{t.Fatalf("key length=%d",len(loaded))}
}
