ARG ALPINE=3.24
FROM docker.io/library/alpine:${ALPINE}
RUN apk add --no-cache samba samba-client samba-common-tools coreutils
COPY smb.conf seed.sh /etc/samba/
COPY variants /etc/samba/variants
RUN adduser -D -H rig \
 && mkdir /share /locked /small /names /sensitive /public \
 && chown rig /share /locked /small /names /sensitive /public
# The command is the name of a variant.
ENTRYPOINT ["/bin/sh", "-c", "ln -sf \"/etc/samba/variants/$1.conf\" /etc/samba/variant.conf && exec smbd --foreground --no-process-group --configfile /etc/samba/smb.conf", "smbd"]
