#include <iostream>
#include <vector>
#include <algorithm>

using namespace std;

const int INF = 1e9;
int dist[22][22];
int dp[1 << 20][20];

int main() {
    int n;
    if (!(cin >> n)) return 0;

    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            cin >> dist[i][j];
        }
    }

    int num_states = 1 << n;
    for (int i = 0; i < num_states; i++) {
        for (int j = 0; j < n; j++) {
            dp[i][j] = INF;
        }
    }

    dp[1][0] = 0; // Bắt đầu từ node 0

    for (int mask = 1; mask < num_states; mask++) {
        for (int u = 0; u < n; u++) {
            if (dp[mask][u] == INF) continue;
            for (int v = 0; v < n; v++) {
                if (!(mask & (1 << v))) {
                    int next_mask = mask | (1 << v);
                    if (dp[next_mask][v] > dp[mask][u] + dist[u][v]) {
                        dp[next_mask][v] = dp[mask][u] + dist[u][v];
                    }
                }
            }
        }
    }

    int res = INF;
    int full_mask = (1 << n) - 1;
    for (int i = 1; i < n; i++) {
        if (dp[full_mask][i] != INF) {
            res = min(res, dp[full_mask][i] + dist[i][0]);
        }
    }
    cout << res << endl;

    return 0;
}