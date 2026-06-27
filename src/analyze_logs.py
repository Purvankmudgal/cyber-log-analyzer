import pandas as pd
from pathlib import Path

base_dir = Path(__file__).resolve().parents[1]
data_file = base_dir / 'data' / 'cyberark_sample_logs.csv'
output_dir = base_dir / 'output'
output_dir.mkdir(exist_ok=True)

df = pd.read_csv(data_file)
df['timestamp'] = pd.to_datetime(df['timestamp'])
df['hour'] = df['timestamp'].dt.hour
df['date'] = df['timestamp'].dt.date

df['flag_failed_login'] = False
df['flag_off_hours'] = False
df['flag_multi_system_access'] = False

failed_counts = (
    df[df['status'].str.lower() == 'failed']
    .groupby('user')
    .size()
    .reset_index(name='failed_count')
)
failed_users = set(failed_counts[failed_counts['failed_count'] >= 3]['user'])
df.loc[df['user'].isin(failed_users) & (df['status'].str.lower() == 'failed'), 'flag_failed_login'] = True

df.loc[(df['hour'] < 8) | (df['hour'] >= 20), 'flag_off_hours'] = True

multi_system = (
    df.groupby(['user', 'date'])['target_system']
    .nunique()
    .reset_index(name='unique_systems')
)
multi_users = multi_system[multi_system['unique_systems'] >= 3][['user', 'date']]
df = df.merge(multi_users.assign(flag_multi_system_access=True), on=['user', 'date'], how='left')
df['flag_multi_system_access'] = df['flag_multi_system_access'].fillna(False)

df['is_suspicious'] = df[['flag_failed_login', 'flag_off_hours', 'flag_multi_system_access']].any(axis=1)
suspicious = df[df['is_suspicious']].copy()

user_summary = suspicious.groupby('user').agg(
    suspicious_events=('user', 'size'),
    failed_login_flags=('flag_failed_login', 'sum'),
    off_hours_flags=('flag_off_hours', 'sum'),
    multi_system_flags=('flag_multi_system_access', 'sum')
).reset_index().sort_values(by='suspicious_events', ascending=False)

suspicious.to_csv(output_dir / 'suspicious_events.csv', index=False)
user_summary.to_csv(output_dir / 'user_summary.csv', index=False)

print('Analysis complete.')
print(f'Suspicious events: {len(suspicious)}')
print(f'Users flagged: {user_summary.shape[0]}')
