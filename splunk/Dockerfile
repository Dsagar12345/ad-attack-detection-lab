FROM splunk/splunk:10.9.0
COPY --chown=splunk:splunk ad_attack_detection /opt/splunk-etc/apps/ad_attack_detection
COPY --chown=splunk:splunk small_lab /opt/splunk-etc/apps/small_lab

# Splunk copies /opt/splunk-etc to a volume, but only the first time it starts.
# This copies the lab's part every time, so that changed rules are used as well.
USER root
RUN echo 'cp -r /opt/splunk-etc/apps/ad_attack_detection /opt/splunk-etc/apps/small_lab /opt/splunk/etc/apps/' >> /sbin/updateetc.sh
USER ansible
