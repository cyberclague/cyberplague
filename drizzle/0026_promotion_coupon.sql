ALTER TABLE `announcements` ADD COLUMN `couponCode` varchar(64) NULL AFTER `body`;
--> statement-breakpoint
CREATE INDEX `announcements_app_coupon_idx` ON `announcements` (`appId`, `couponCode`);

INSERT INTO `paymentPlans` (`appId`, `planId`, `durationDays`, `amountMinor`, `currency`, `status`, `version`)
SELECT a.`id`, 'cyber-1d', 1, 1000, 'BRL', 'active', COALESCE((SELECT MAX(p.`version`) + 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-1d'), 1)
FROM `apps` a
WHERE a.`slug` = 'cyber-plague'
  AND NOT EXISTS (SELECT 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-1d' AND p.`status` = 'active');
--> statement-breakpoint
INSERT INTO `paymentPlans` (`appId`, `planId`, `durationDays`, `amountMinor`, `currency`, `status`, `version`)
SELECT a.`id`, 'cyber-7d', 7, 3500, 'BRL', 'active', COALESCE((SELECT MAX(p.`version`) + 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-7d'), 1)
FROM `apps` a
WHERE a.`slug` = 'cyber-plague'
  AND NOT EXISTS (SELECT 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-7d' AND p.`status` = 'active');
--> statement-breakpoint
INSERT INTO `paymentPlans` (`appId`, `planId`, `durationDays`, `amountMinor`, `currency`, `status`, `version`)
SELECT a.`id`, 'cyber-16d', 16, 5500, 'BRL', 'active', COALESCE((SELECT MAX(p.`version`) + 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-16d'), 1)
FROM `apps` a
WHERE a.`slug` = 'cyber-plague'
  AND NOT EXISTS (SELECT 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-16d' AND p.`status` = 'active');
--> statement-breakpoint
INSERT INTO `paymentPlans` (`appId`, `planId`, `durationDays`, `amountMinor`, `currency`, `status`, `version`)
SELECT a.`id`, 'cyber-30d', 30, 10000, 'BRL', 'active', COALESCE((SELECT MAX(p.`version`) + 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-30d'), 1)
FROM `apps` a
WHERE a.`slug` = 'cyber-plague'
  AND NOT EXISTS (SELECT 1 FROM `paymentPlans` p WHERE p.`appId` = a.`id` AND p.`planId` = 'cyber-30d' AND p.`status` = 'active');
