FROM docker.io/library/alpine:3
RUN apk add --no-cache samba samba-client samba-common-tools coreutils
COPY smb.conf smb-encrypted.conf /etc/samba/
RUN adduser -D -H rig \
 && mkdir /share /locked /small \
 && chown rig /share /locked /small
ENTRYPOINT ["smbd", "--foreground", "--no-process-group", "--configfile"]
CMD ["/etc/samba/smb.conf"]
