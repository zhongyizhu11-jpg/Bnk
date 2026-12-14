// Disposable Android emulator only. Both replies must come from the host's isolated echo service.
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int probe(int type) {
    struct sockaddr_in remote = { .sin_family=AF_INET, .sin_port=htons(42000) };
    inet_pton(AF_INET,"192.0.2.42",&remote.sin_addr);
    int fd=socket(AF_INET,type,0);
    const char *request = type==SOCK_STREAM ? "bnk-tcp" : "bnk-udp";
    char buf[16]={0};
    alarm(10);
    if (fd<0 || connect(fd,(struct sockaddr*)&remote,sizeof(remote)) ||
        send(fd,request,7,0)!=7) {
        perror(request);
        return 1;
    }
    ssize_t n=recv(fd,buf,10,MSG_WAITALL);
    if (n!=10 || memcmp(buf,"ok:",3) || memcmp(buf+3,request,7)) {
        fprintf(stderr,"%s invalid reply (%zd bytes)\n",request,n);
        if (n<0) perror(request);
        return 1;
    }
    alarm(0);
    close(fd);
    printf("received %s\n",buf);
    return 0;
}

int main(void) {
    return probe(SOCK_STREAM) || probe(SOCK_DGRAM);
}
