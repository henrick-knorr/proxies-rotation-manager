package security

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

func LoadEncryptionKey(environmentValue,filePath string)([]byte,error) {
	value:=strings.TrimSpace(environmentValue)
	if filePath!="" {
		raw,err:=os.ReadFile(filePath)
		if err!=nil{return nil,fmt.Errorf("read encryption key file: %w",err)}
		value=strings.TrimSpace(string(raw))
	}
	if value==""{return nil,errors.New("encryption key is required; refusing to generate an ephemeral key")}
	key,err:=base64.RawStdEncoding.DecodeString(value)
	if err!=nil{key,err=base64.StdEncoding.DecodeString(value)}
	if err!=nil{return nil,errors.New("encryption key must be base64-encoded")}
	if len(key)!=EncryptionKeySize{return nil,fmt.Errorf("decoded encryption key must be %d bytes",EncryptionKeySize)}
	return key,nil
}
