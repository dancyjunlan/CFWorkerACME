import { useState } from 'react';
import { Button } from 'antd';
import { motion, AnimatePresence } from 'framer-motion';
import { ChevronRight, Globe, PlayCircle } from 'lucide-react';
import SectionHeader from '@components/Layout/SectionHeader';
import StatusPulse from '@components/molecules/StatusPulse';
import Pill from '@components/atoms/Pill';
import CodeInline from '@components/atoms/CodeInline';
import CopyButton from '@components/molecules/CopyButton';
import type { Order, DomainItem } from '@api/types';
import { AUTH_MAP, FLAG_PULSE, FLAG_MAP } from '@utils/constants';
import styles from './Order.module.css';

export interface DomainVerifyProps {
  order: Order;
  onVerifySingle: (name: string) => void;
}

export default function DomainVerify({
  order,
  onVerifySingle,
}: DomainVerifyProps) {
  const list = order.list || [];
  const pendingCount = list.filter((d) => d.flag !== undefined && d.flag < 3).length;

  return (
    <div className={styles.verifyCard}>
      <SectionHeader
        icon={<Globe size={16} />}
        title={`域名验证 (${list.length} 个)`}
        subtitle={pendingCount > 0 ? `${pendingCount} 个待处理` : '全部已处理'}
      />

      <div className={styles.domainPanels}>
        {list.map((d, i) => (
          <DomainPanel
            key={i}
            domain={d}
            onVerify={() => onVerifySingle(d.name)}
          />
        ))}
      </div>
    </div>
  );
}

function DomainPanel({
  domain,
  onVerify,
}: {
  domain: DomainItem;
  onVerify: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const flag = domain.flag ?? 0;
  const pulseStatus = FLAG_PULSE[flag] || 'pending';
  const isVerifiable = flag === 2;

  const cleanDomain = domain.name.replace(/^\*\./, '');
  const isWildcard = domain.name.startsWith('*.') || !!domain.wild;
  const isCfDirect = domain.type === 'dns-auto' && domain.mode === 'cf-direct';
  const isDcvCname = domain.type === 'dns-auto' && domain.mode !== 'cf-direct';
  const isHttp = domain.type === 'web-self' && !isWildcard && !!domain.token;

  const recordName = isHttp
    ? `http://${cleanDomain}/.well-known/acme-challenge/${domain.token || ''}`
    : `_acme-challenge.${cleanDomain}`;
  const recordType = isHttp ? 'HTTP-01' : isDcvCname ? 'CNAME' : 'TXT';
  const recordValue = isDcvCname
    ? domain.auto || '-'
    : domain.auth || '-';
  const hintText = isCfDirect
    ? '系统已通过 Cloudflare API 自动管理此 TXT 记录，无需手动配置 DNS：'
    : isHttp
      ? '请在您的 Web 服务器上部署以下验证文件（确保公网 HTTP 80 端口可访问）：'
      : isDcvCname
        ? '请在您的 DNS 提供商中添加以下 CNAME 委托记录（配置一次即可永久自动续期）：'
        : '请在您的 DNS 提供商中添加以下 TXT 记录以完成验证：';

  return (
    <div className={styles.domainPanel}>
      <button
        type="button"
        className={styles.domainPanelHead}
        onClick={() => setExpanded(!expanded)}
      >
        <div className={styles.domainPanelLeft}>
          <StatusPulse status={pulseStatus} size={8} />
          <CodeInline color={domain.name.startsWith('*') ? 'accent' : 'brand'}>
            {domain.name}
          </CodeInline>
          <Pill variant="neutral" size="xs">
            {AUTH_MAP[domain.type] || domain.type}
          </Pill>
          <Pill
            variant={
              flag === 5
                ? 'ok'
                : flag < 0
                  ? 'err'
                  : flag >= 3
                    ? 'lemon'
                    : 'info'
            }
            size="xs"
          >
            {FLAG_MAP[flag] || '等待中'}
          </Pill>
        </div>
        <motion.div
          animate={{ rotate: expanded ? 90 : 0 }}
          transition={{ duration: 0.2 }}
        >
          <ChevronRight size={16} className={styles.domainPanelArrow} />
        </motion.div>
      </button>

      <AnimatePresence initial={false}>
        {expanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.25 }}
            className={styles.domainPanelBody}
          >
            <div className={styles.domainPanelInner}>
              <div className={styles.hint}>{hintText}</div>

              <div className={styles.dnsTable}>
                <DnsRow label={isHttp ? '验证方式' : '记录类型'} value={recordType} />
                <DnsRow label={isHttp ? '验证路径' : '记录名称'} value={recordName} mono={isHttp} />
                <DnsRow label={isHttp ? '文件内容' : '记录值'} value={recordValue} mono />
                {!isHttp && (
                  <DnsRow
                    label="验证命令"
                    value={`nslookup -q=${recordType} ${recordName}`}
                    mono
                  />
                )}
                {domain.text && (
                  <DnsRow label="当前状态" value={domain.text} />
                )}
              </div>

              <div className={styles.domainActions}>
                <Button
                  type="primary"
                  icon={<PlayCircle size={14} />}
                  onClick={onVerify}
                  disabled={!isVerifiable}
                >
                  {isVerifiable ? '触发验证' : flag >= 4 ? '已通过验证' : '耐心等待...'}
                </Button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

function DnsRow({
  label,
  value,
  mono,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className={styles.dnsRow}>
      <div className={styles.dnsLabel}>{label}</div>
      <div className={styles.dnsValue}>
        <code className={mono ? styles.dnsValueMono : styles.dnsValueText}>
          {value}
        </code>
        <CopyButton text={value} successMsg={`${label}已复制`} size={13} />
      </div>
    </div>
  );
}
