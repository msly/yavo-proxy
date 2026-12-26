/* Diagnostic only, no network, no private-key or PEM logging. Independently
 * compare the exact unmodified trusted shim with individual OpenSSL APIs
 * in separate processes. Do not use this program as product authorization. */
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
int32_t yavo_native_proxy_tls_open(const uint8_t *,uint64_t,void **);
void yavo_native_proxy_tls_drop(void *);
static const char host[]="tls-native-fixture.test";
static void diag(const char *step,int ok) {
    unsigned long e=ERR_peek_last_error();
    printf("%s=%d openssl_error=%lx lib=%d reason=%d\n",
           step,ok,e,ERR_GET_LIB(e),ERR_GET_REASON(e));
    fflush(stdout);
}
static int whitespace(uint8_t c) {
    return c==' ' || c=='\t' || c=='\r' || c=='\n';
}
static int apis(const uint8_t *pem,size_t n) {
    SSL_CTX *ctx=NULL; SSL *ssl=NULL; BIO *ca=NULL,*inside=NULL,*wire=NULL;
    X509 *cert=NULL; int rc=1;
    unsigned long linked=OpenSSL_version_num();
    printf("header_version=%lx linked_version=%lx\n",(unsigned long)OPENSSL_VERSION_NUMBER,linked);
    if(linked!=OPENSSL_VERSION_NUMBER){diag("versionMatch",0);goto out;}
    if(!OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG,NULL)){diag("initialize",0);goto out;}
    diag("initialize",1); ERR_clear_error();
    ctx=SSL_CTX_new(TLS_client_method());diag("context",ctx!=NULL);if(!ctx)goto out;
    int min=SSL_CTX_set_min_proto_version(ctx,TLS1_2_VERSION);
    int max=SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION);
    diag("versions",min&&max);if(!min||!max)goto out;
    SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,NULL);
    SSL_CTX_set_options(ctx,SSL_OP_NO_RENEGOTIATION|SSL_OP_NO_COMPRESSION|SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_cert_list(ctx,65536);
    SSL_CTX_set_mode(ctx,SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    int early=SSL_CTX_set_max_early_data(ctx,0);diag("disableEarlyData",early);if(!early)goto out;
    ca=BIO_new_mem_buf(pem,(int)n);diag("memoryBIO",ca!=NULL);if(!ca)goto out;
    cert=PEM_read_bio_X509(ca,NULL,NULL,NULL);diag("parseCertificate",cert!=NULL);if(!cert)goto out;
    int clean=1;uint8_t rest[256];
    while(clean&&BIO_ctrl_pending(ca)){
        int got=BIO_read(ca,rest,sizeof rest);if(got<=0){clean=0;break;}
        for(int i=0;i<got;i++)if(!whitespace(rest[i]))clean=0;
    }
    diag("noSecondCertificateOrTail",clean);if(!clean)goto out;
    int is_ca=X509_check_ca(cert);diag("checkCA",is_ca);if(is_ca<=0)goto out;
    int trusted=X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx),cert);diag("addTrust",trusted);if(!trusted)goto out;
    ssl=SSL_new(ctx);diag("createSSL",ssl!=NULL);if(!ssl)goto out;
    SSL_set_hostflags(ssl,X509_CHECK_FLAG_NEVER_CHECK_SUBJECT|X509_CHECK_FLAG_NO_WILDCARDS);
    int identity=SSL_set1_host(ssl,host);diag("setHost",identity);if(!identity)goto out;
    int sni=SSL_set_tlsext_host_name(ssl,host);diag("setSNI",sni);if(!sni)goto out;
    int pair=BIO_new_bio_pair(&inside,65536,&wire,65536);
    diag("pair",pair);if(!pair)goto out;
    SSL_set_bio(ssl,inside,inside);inside=NULL;
    SSL_set_connect_state(ssl);diag("connectState",1);rc=0;
out:
    SSL_free(ssl);BIO_free(inside);BIO_free(wire);X509_free(cert);BIO_free(ca);SSL_CTX_free(ctx);
    return rc;
}
int main(int argc,char **argv) {
    if(argc!=2 || (strcmp(argv[1],"direct")&&strcmp(argv[1],"apis")))return 2;
    uint8_t encoded[65536]={0};size_t h=sizeof(host)-1;encoded[0]=(uint8_t)h;
    memcpy(encoded+1,host,h);
    size_t n=fread(encoded+1+h,1,65281,stdin);
    if(ferror(stdin)||n>65280||!feof(stdin))return 2;
    printf("encodedBytes=%zu\n",n+1+h);
    if(!strcmp(argv[1],"apis"))return apis(encoded+1+h,n);
    void *state=NULL; /* no OpenSSL call before unchanged shim */
    int32_t status=yavo_native_proxy_tls_open(encoded,(uint64_t)(n+1+h),&state);
    printf("shimStatus=%" PRId32 " hasPartialOrCompleteState=%d\n",status,state!=NULL);
    diag("shimOpen",status==0);
    // Same exact destroy rule as yv_native_resource_open, including
    // destroyable partial state on error.
    if(state)yavo_native_proxy_tls_drop(state);
    return status?1:0;
}
