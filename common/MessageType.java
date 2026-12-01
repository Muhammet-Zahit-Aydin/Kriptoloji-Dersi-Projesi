// src/common/MessageType.java
package common ;

public enum MessageType {

    REGISTER ,
    TEXT ,
    FILE_START ,
    FILE_CHUNK ,
    FILE_END ,
    KEY_EXCHANGE ,
    ACK ,
    ERROR ,
    KEY_EXCHANGE_INIT ,
    KEY_EXCHANGE_REPLY ,
    DATA_TRANSFER ,
    DISCONNECT , 
    RSA_PUB_KEY_EXCHANGE ,
    AES_KEY_EXCHANGE ,
    DH_PUB_KEY_EXCHANGE ,
    ECDH_PUB_KEY_EXCHANGE ,
    HANDSHAKE_SUCCESS ,
    HANDSHAKE_FAILED

}