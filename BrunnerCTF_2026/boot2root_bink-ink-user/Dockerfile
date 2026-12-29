FROM debian@sha256:fac46bff2e02f51425b6e33b0e1169f55dfb053d83511ca28aa50c09fd5ed7a4

RUN apt-get update && apt-get install -y \
squashfs-tools \
python3-requests \
openssl \
tar \
socat \
squid \
sudo \
supervisor


RUN useradd -m -s /bin/bash brunner_operator

COPY etc /etc
COPY bin /bin

# Make sure our tools are executable and work
RUN chmod 755 /bin/bink_ink_update_tool.py
RUN chmod 755 /bin/bink_ink_apply.sh

COPY brunner_operator /home/brunner_operator
RUN chown brunner_operator:brunner_operator /home/brunner_operator/bink_ink_verify.sh
RUN chmod +x /home/brunner_operator/bink_ink_verify.sh

COPY flag_root.txt /root
COPY flag_user.txt /home/brunner_operator

RUN chmod 400 /root/flag_root.txt
RUN chmod 444 /home/brunner_operator/flag_user.txt


RUN echo "brunner_operator ALL=(root) NOPASSWD: /bin/bink_ink_apply.sh" >> /etc/sudoers


EXPOSE 8000
CMD ["supervisord", "-c", "/etc/supervisor/conf.d/supervisord.conf"]
